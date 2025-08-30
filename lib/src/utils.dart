import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';
import 'package:cryptography/cryptography.dart';
import 'models.dart';

final _rnd = Random.secure();

Uint8List randBytes(int n) {
  final out = Uint8List(n);
  for (var i = 0; i < n; i++) {
    out[i] = _rnd.nextInt(256);
  }
  return out;
}

Cipher selectAead(AeadAlgorithm alg) {
  switch (alg) {
    case AeadAlgorithm.chacha20Poly1305:
      return Chacha20.poly1305Aead();
    case AeadAlgorithm.aesGcm:
      return AesGcm.with256bits();
  }
}

Future<SecretKey> hkdfLabel(
  SecretKey key,
  String label,
) async {
  final hkdf = Hkdf(hmac: Hmac.sha256(), outputLength: 32);
  final bytes = await key.extractBytes();
  if (bytes.isEmpty) {
    throw StateError('HKDF input empty for $label');
  }
  final salt = Utf8Encoder().convert('cyphermask/$label/salt');
  return hkdf.deriveKey(
    secretKey: SecretKey(bytes),
    nonce: salt,
    info: Utf8Encoder().convert('cyphermask/$label'),
  );
}

Future<SecretKey> hkdfConcat(
  List<SecretKey> parts,
  String label,
) async {
  if (parts.isEmpty) {
    throw StateError('HKDF parts empty for $label');
  }
  final out = BytesBuilder();
  for (final p in parts) {
    final b = await p.extractBytes();
    if (b.isEmpty) {
      throw StateError('HKDF part empty in $label');
    }
    out.add(b);
  }
  final ikm = out.toBytes();
  final hkdf = Hkdf(hmac: Hmac.sha256(), outputLength: 32);
  final salt = Utf8Encoder().convert('cyphermask/$label/salt');
  return hkdf.deriveKey(
    secretKey: SecretKey(ikm),
    nonce: salt,
    info: Utf8Encoder().convert('cyphermask/$label'),
  );
}
