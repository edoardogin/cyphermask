import 'dart:convert';
import 'package:cryptography/cryptography.dart';
import 'models.dart';
import 'utils.dart';
import 'packet.dart';

class Session {
  final SecretKey _sendChainKey;
  final SecretKey _recvChainKey;
  final SimplePublicKey peerStaticX25519;
  final SimpleKeyPair  localX25519KeyPair;
  final AeadAlgorithm aead;
  final SessionOptions options;

  int _sendCounter = 0;
  int _recvCounter = -1;

  Session({
    required SecretKey rootKey,
    required SecretKey sendChainKey,
    required SecretKey recvChainKey,
    required this.peerStaticX25519,
    required this.localX25519KeyPair,
    required this.aead,
    required this.options,
  })  : _sendChainKey = sendChainKey,
        _recvChainKey = recvChainKey;

  Future<Packet> encrypt({
    required List<int> plaintext,
    Map<String, Object?>? aad,
  }) async {
    final alg = selectAead(aead);
    final nonce = randBytes(12);
    final eph = await X25519().newKeyPair();
    final ephPub = await eph.extractPublicKey();

    final shared = await X25519().sharedSecretKey(
      keyPair: eph,
      remotePublicKey: peerStaticX25519,
    );

    final msgKey = await _deriveMessageKey(_sendChainKey, shared, _sendCounter);

    final payload = options.sealedSender ? _sealSender(plaintext, aad: aad) : plaintext;

    final secretBox = await alg.encrypt(
      payload,
      secretKey: msgKey,
      nonce: nonce,
      aad: aad == null ? <int>[] : List<int>.from(utf8.encode(jsonEncode(aad))),
    );

    final ct = <int>[
      ...secretBox.cipherText,
      ...secretBox.mac.bytes
    ];

    final pkt = Packet(
      alg: aead,
      counter: _sendCounter,
      nonce: nonce,
      ephemeralPublicKey: ephPub.bytes,
      ciphertext: ct,
    );

    _sendCounter++;
    return pkt;
  }

    Future<DecryptResult> decrypt(Packet packet, { Map<String, Object?>? aad }) async {
    if (packet.counter <= _recvCounter) {
      throw StateError('Replay or out-of-order not supported');
    }

    final alg = selectAead(packet.alg);
    final ephPub = SimplePublicKey(packet.ephemeralPublicKey, type: KeyPairType.x25519);

    final shared = await X25519().sharedSecretKey(
      keyPair: localX25519KeyPair,
      remotePublicKey: ephPub,
    );

    final msgKey = await _deriveMessageKey(_recvChainKey, shared, packet.counter);

    if (packet.ciphertext.length < 16) {
      throw StateError('Ciphertext too short');
    }
    final macBytes = packet.ciphertext.sublist(packet.ciphertext.length - 16);
    final ctBytes  = packet.ciphertext.sublist(0, packet.ciphertext.length - 16);

    final aadBytes = aad == null ? <int>[] : List<int>.from(utf8.encode(jsonEncode(aad)));

    final plaintext = await alg.decrypt(
      SecretBox(ctBytes, nonce: packet.nonce, mac: Mac(macBytes)),
      secretKey: msgKey,
      aad: aadBytes,
    );

    _recvCounter = packet.counter;
    return DecryptResult(plaintext: plaintext, counter: packet.counter);
  }


  Future<SecretKey> _deriveMessageKey(
    SecretKey chainKey,
    SecretKey sharedSecret,
    int counter,
  ) async {
    final chainBytes = await chainKey.extractBytes();
    final sharedBytes = await sharedSecret.extractBytes();
    if (chainBytes.isEmpty || sharedBytes.isEmpty) {
      throw StateError('HKDF input empty: chain=${chainBytes.length} shared=${sharedBytes.length}');
    }
    final hkdf = Hkdf(hmac: Hmac.sha256(), outputLength: 32);
    final info = utf8.encode('cyphermask/msg/$counter');

    return hkdf.deriveKey(
      secretKey: SecretKey(sharedBytes),
      nonce: chainBytes,
      info: info,
    );
  }

  List<int> _sealSender(List<int> plaintext, {Map<String, Object?>? aad}) {
    return plaintext;
  }
}
