
export 'src/models.dart';
export 'src/identity.dart';
export 'src/prekeys.dart';
export 'src/packet.dart';
export 'src/session.dart';
export 'src/x3dh.dart';
export 'src/file_io.dart';

import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';

import 'src/models.dart';
import 'src/identity.dart';
import 'src/prekeys.dart';
import 'src/packet.dart';
import 'src/session.dart';
import 'src/x3dh.dart';
import 'src/file_io.dart';

class CypherMask {
  final AeadAlgorithm aead;
  final SessionOptions options;

  CypherMask({
    this.aead = AeadAlgorithm.chacha20Poly1305,
    this.options = const SessionOptions(),
  });


  static Future<(Session alice, Session bob, Packet init)> bootstrapPair() async {
    final alice = await Identity.generate();
    final bob = await Identity.generate();
    final (bundle, secret) = await PreKeys.generate(identity: bob, count: 8);

    final ax = await SessionX3DH.initiate(
      myIdentity: alice,
      peerBundle: bundle,
      aead: AeadAlgorithm.chacha20Poly1305,
    );
    final bSess = await SessionX3DH.responder(
      myIdentity: bob,
      localPreKeys: (bundle, secret),
      receivedInitPacket: ax.initPacket,
      initiatorStaticX25519: await alice.x25519PublicKey,
      aead: AeadAlgorithm.chacha20Poly1305,
    );
    return (ax.session, bSess, ax.initPacket);
  }

  Future<(SessionX3DH, Packet)> startSession({
    required Identity me,
    required PreKeyBundle peerBundle,
  }) async {
    final sx = await SessionX3DH.initiate(
      myIdentity: me,
      peerBundle: peerBundle,
      aead: aead,
      options: options,
    );
    return (sx, sx.initPacket);
  }

  Future<Session> acceptSession({
    required Identity me,
    required (PreKeyBundle, PreKeysSecret) localPreKeys,
    required Packet initPacket,
    required SimplePublicKey initiatorStaticX25519,
  }) {
    return SessionX3DH.responder(
      myIdentity: me,
      localPreKeys: localPreKeys,
      receivedInitPacket: initPacket,
      initiatorStaticX25519: initiatorStaticX25519,
      aead: aead,
      options: options,
    );
  }

  Future<Packet> encryptMediaFrame({
    required Session sender,
    required Uint8List encodedFrame,
    required int counter,
    int epoch = 0,
    String? codec,
    int? timestampMs,
  }) {
    final aad = <String, Object?>{
      'epoch': epoch,
      'counter': counter,
      if (codec != null) 'codec': codec,
      if (timestampMs != null) 'ts_ms': timestampMs,
      'type': 'media_aad_v1',
    };
    return sender.encrypt(
      plaintext: encodedFrame,
      aad: aad,
    );
  }

  Future<Uint8List> decryptMediaFrame({
    required Session receiver,
    required Packet packet,
    required int counter,
    int epoch = 0,
    String? codec,
    int? timestampMs,
  }) async {
    final aad = <String, Object?>{
      'epoch': epoch,
      'counter': counter,
      if (codec != null) 'codec': codec,
      if (timestampMs != null) 'ts_ms': timestampMs,
      'type': 'media_aad_v1',
    };
    final out = await receiver.decrypt(packet, aad: aad);
    return Uint8List.fromList(out.plaintext);
  }

  static Uint8List buildMediaChunkFrame({
    required Packet packet,
    required int counter,
    int epoch = 0,
    String codec = 'opus',
    int? timestampMs,
  }) {
    final map = <String, dynamic>{
      'type': 'media_chunk',
      'epoch': epoch,
      'counter': counter,
      'codec': codec,
      'ts_ms': timestampMs,
      'packet': base64Encode(packet.toBytes()),
    };
    return Uint8List.fromList(utf8.encode(jsonEncode(map)));
  }

  static ({
    int epoch,
    int counter,
    String codec,
    int? timestampMs,
    Packet packet,
  }) parseMediaChunkFrame(Uint8List frameBytes) {
    final m = jsonDecode(utf8.decode(frameBytes)) as Map<String, dynamic>;
    if (m['type'] != 'media_chunk') {
      throw StateError('Wrong frame type: ${m['type']}');
    }
    return (
      epoch: (m['epoch'] as num).toInt(),
      counter: (m['counter'] as num).toInt(),
      codec: m['codec'] as String,
      timestampMs: (m['ts_ms'] as num?)?.toInt(),
      packet: Packet.fromBytes(base64Decode(m['packet'])),
    );
  }



  Future<Packet> encryptText(Session s, String msg) =>
      s.encrypt(plaintext: utf8.encode(msg));

  Future<String> decryptText(Session s, Packet p) async {
    final out = await s.decrypt(p);
    return utf8.decode(out.plaintext);
  }


  Future<FileSendResult> encryptFile({
    required Session sender,
    required Uint8List fileBytes,
    required String fileName,
    String? mimeType,
    int chunkSize = 32 * 1024,
  }) {
    return FileIO.encryptFile(
      session: sender,
      fileBytes: fileBytes,
      fileName: fileName,
      mimeType: mimeType,
      chunkSize: chunkSize,
    );
  }

  Future<Uint8List> decryptFile({
    required Session receiver,
    required FileManifest manifest,
    required List<Packet> chunks,
  }) {
    final wire = chunks.map((p) => PacketLite(p.toBytes())).toList();
    return FileIO.decryptFile(
      session: receiver,
      manifest: manifest,
      chunks: wire,
    );
  }


  Future<Uint8List> buildInitFrame({
    required Identity me,
    required SessionX3DH sessionX3DH,
    bool includeEd25519Pub = false,
    bool signTranscript = false,
  }) async {
    final initBytes = sessionX3DH.initPacket.toBytes();
    final map = <String, dynamic>{
      'type': 'x3dh_init',
      'initiator_ikx': base64Encode((await me.x25519PublicKey).bytes),
      'init_packet': base64Encode(initBytes),
    };

    if (includeEd25519Pub) {
      map['initiator_ed25519'] =
          base64Encode((await me.ed25519PublicKey).bytes);
    }

    if (signTranscript) {
      final digest = (await Sha256().hash(initBytes)).bytes;
      final sig = await Ed25519().sign(digest, keyPair: me.ed25519KeyPair);
      map['sig_ed25519'] = base64Encode(sig.bytes);
    }

    return Uint8List.fromList(utf8.encode(jsonEncode(map)));
  }

  static ({
    Packet initPacket,
    SimplePublicKey initiatorIkx,
    List<int>? sigEd25519,
    SimplePublicKey? initiatorEd25519
  }) parseInitFrame(Uint8List frameBytes) {
    final m = jsonDecode(utf8.decode(frameBytes)) as Map<String, dynamic>;
    if (m['type'] != 'x3dh_init') {
      throw StateError('Wrong frame type: ${m['type']}');
    }
    final initPacket = Packet.fromBytes(base64Decode(m['init_packet']));
    final initiatorIkx = SimplePublicKey(
      base64Decode(m['initiator_ikx']),
      type: KeyPairType.x25519,
    );

    List<int>? sig;
    if (m['sig_ed25519'] != null) {
      sig = base64Decode(m['sig_ed25519']);
    }
    SimplePublicKey? ed;
    if (m['initiator_ed25519'] != null) {
      ed = SimplePublicKey(
        base64Decode(m['initiator_ed25519']),
        type: KeyPairType.ed25519,
      );
    }

    return (
      initPacket: initPacket,
      initiatorIkx: initiatorIkx,
      sigEd25519: sig,
      initiatorEd25519: ed
    );
  }

  static Future<bool> verifyInitSignature({
    required Packet initPacket,
    required List<int> signatureBytes,
    required SimplePublicKey ed25519Pub,
  }) async {
    final digest = (await Sha256().hash(initPacket.toBytes())).bytes;
    return Ed25519().verify(
      digest,
      signature: Signature(signatureBytes, publicKey: ed25519Pub),
    );
  }

  static Uint8List buildMsgFrame(Packet p) {
    final map = <String, dynamic>{
      'type': 'msg',
      'packet': base64Encode(p.toBytes()),
    };
    return Uint8List.fromList(utf8.encode(jsonEncode(map)));
  }

  static Packet parseMsgFrame(Uint8List frameBytes) {
    final m = jsonDecode(utf8.decode(frameBytes)) as Map<String, dynamic>;
    if (m['type'] != 'msg') {
      throw StateError('Wrong frame type: ${m['type']}');
    }
    return Packet.fromBytes(base64Decode(m['packet']));
  }

  static Uint8List buildFileManifestFrame(FileSendResult send) {
    final map = <String, dynamic>{
      'type': 'file_manifest',
      'manifest': send.manifest.toJson(),
    };
    return Uint8List.fromList(utf8.encode(jsonEncode(map)));
  }

  static FileManifest parseFileManifestFrame(Uint8List frameBytes) {
    final m = jsonDecode(utf8.decode(frameBytes)) as Map<String, dynamic>;
    if (m['type'] != 'file_manifest') {
      throw StateError('Wrong frame type: ${m['type']}');
    }
    return FileManifest.fromJson(m['manifest'] as Map<String, dynamic>);
  }

  static Uint8List buildFileChunkFrame({
    required Packet chunk,
    required int index,
    required int total,
  }) {
    final map = <String, dynamic>{
      'type': 'file_chunk',
      'index': index,
      'total': total,
      'packet': base64Encode(chunk.toBytes()),
    };
    return Uint8List.fromList(utf8.encode(jsonEncode(map)));
  }

  static ({int index, int total, Packet packet}) parseFileChunkFrame(Uint8List frameBytes) {
    final m = jsonDecode(utf8.decode(frameBytes)) as Map<String, dynamic>;
    if (m['type'] != 'file_chunk') {
      throw StateError('Wrong frame type: ${m['type']}');
    }
    return (
      index: m['index'] as int,
      total: m['total'] as int,
      packet: Packet.fromBytes(base64Decode(m['packet'])),
    );
  }


}
