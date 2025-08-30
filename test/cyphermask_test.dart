import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:cyphermask/cyphermask.dart';

Future<(Session alice, Session bob)> _bootstrap() async {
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

  return (ax.session, bSess);
}

void main() {
  test('Alice -> Bob round-trip (text)', () async {
    final (alice, bob) = await _bootstrap();

    final msg = 'Hello Bob!';
    final pkt = await alice.encrypt(plaintext: utf8.encode(msg));
    final res = await bob.decrypt(pkt);
    expect(utf8.decode(res.plaintext), equals(msg));
  });

  test('Tamper detection (MAC)', () async {
    final (alice, bob) = await _bootstrap();

    final pkt = await alice.encrypt(plaintext: utf8.encode('tamper'));
    final bytes = pkt.toBytes();

    bytes[bytes.length - 1] ^= 0x01;
    final tampered = Packet.fromBytes(bytes);

    await expectLater(() => bob.decrypt(tampered), throwsA(isA<Exception>()));
  });

  test('Replay rejected', () async {
    final (alice, bob) = await _bootstrap();

    final pkt = await alice.encrypt(plaintext: utf8.encode('one'));
    final _ = await bob.decrypt(pkt);
    await expectLater(() => bob.decrypt(pkt), throwsA(isA<StateError>()));
  });

  test('Packet serialization round-trip', () async {
    final (alice, _) = await _bootstrap();

    final pkt = await alice.encrypt(plaintext: utf8.encode('serialize'));
    final bytes = pkt.toBytes();
    final parsed = Packet.fromBytes(bytes);

    expect(parsed.alg, equals(pkt.alg));
    expect(parsed.counter, equals(pkt.counter));
    expect(parsed.nonce, equals(pkt.nonce));
    expect(parsed.ephemeralPublicKey, equals(pkt.ephemeralPublicKey));
    expect(parsed.ciphertext, equals(pkt.ciphertext));
  });

  test('File transfer round-trip', () async {
    final (alice, bob) = await _bootstrap();
    final rnd = Random(7);
    final data = Uint8List.fromList(List<int>.generate(150_000, (_) => rnd.nextInt(256)));

    final mask = CypherMask(aead: AeadAlgorithm.chacha20Poly1305);
    final send = await mask.encryptFile(
      sender: alice,
      fileBytes: data,
      fileName: 'test.bin',
      mimeType: 'application/octet-stream',
      chunkSize: 32 * 1024,
    );

    final reassembled = await mask.decryptFile(
      receiver: bob,
      manifest: send.manifest,
      chunks: send.wire.map((pktLite) => Packet.fromBytes(pktLite.bytes)).toList(),
    );

    expect(reassembled.length, equals(data.length));
    expect(reassembled, equals(data));
  });
  test('File transfer tamper on one chunk -> fails', () async {
    final (alice, bob) = await _bootstrap();
    final data = Uint8List.fromList(List<int>.generate(80_000, (i) => i % 251));

    final mask = CypherMask();
    final send = await mask.encryptFile(
      sender: alice,
      fileBytes: data,
      fileName: 'tamper.bin',
      chunkSize: 16 * 1024,
    );

    final packets = send.wire
        .map((pktLite) => Packet.fromBytes(pktLite.bytes))
        .toList();

    final idx = 2;
    final p = packets[idx];
    final ct = List<int>.from(p.ciphertext);
    expect(ct.length, greaterThan(16), reason: 'ciphertext must include 16-byte tag');
    ct[ct.length - 1] ^= 0x01;

    packets[idx] = Packet(
      alg: p.alg,
      counter: p.counter,
      nonce: List<int>.from(p.nonce),
      ephemeralPublicKey: List<int>.from(p.ephemeralPublicKey),
      ciphertext: ct,
    );

    await expectLater(
      () => mask.decryptFile(
        receiver: bob,
        manifest: send.manifest,
        chunks: packets,
      ),
      throwsA(isA<Exception>()),
    );
  });
  }
