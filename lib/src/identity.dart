import 'dart:convert';
import 'package:cryptography/cryptography.dart';

class Identity {
  final SimpleKeyPair ed25519KeyPair;
  final SimpleKeyPair x25519KeyPair;

  Identity({required this.ed25519KeyPair, required this.x25519KeyPair});

  static final _ed25519 = Ed25519();
  static final _x25519 = X25519();

  static Future<Identity> generate() async {
    final sign = await _ed25519.newKeyPair();
    final kex = await _x25519.newKeyPair();
    return Identity(ed25519KeyPair: sign, x25519KeyPair: kex);
  }

  Future<Map<String, dynamic>> export() async {
    final edPriv = await ed25519KeyPair.extractPrivateKeyBytes();
    final edPub = (await ed25519KeyPair.extractPublicKey()).bytes;
    final xPriv = await x25519KeyPair.extractPrivateKeyBytes();
    final xPub = (await x25519KeyPair.extractPublicKey()).bytes;
    return {
      'ed25519': {
        'private': base64Encode(edPriv),
        'public': base64Encode(edPub),
      },
      'x25519': {
        'private': base64Encode(xPriv),
        'public': base64Encode(xPub),
      }
    };
  }

  static Future<Identity> import(Map<String, dynamic> data) async {
    final ed = data['ed25519'] as Map;
    final x = data['x25519'] as Map;
    final edPriv = SimpleKeyPairData(
      base64Decode(ed['private']),
      publicKey: SimplePublicKey(
        base64Decode(ed['public']),
        type: KeyPairType.ed25519,
      ),
      type: KeyPairType.ed25519,
    );
    final xPriv = SimpleKeyPairData(
      base64Decode(x['private']),
      publicKey: SimplePublicKey(
        base64Decode(x['public']),
        type: KeyPairType.x25519,
      ),
      type: KeyPairType.x25519,
    );
    return Identity(ed25519KeyPair: edPriv, x25519KeyPair: xPriv);
  }

  Future<SimplePublicKey> get ed25519PublicKey async =>
      ed25519KeyPair.extractPublicKey();

  Future<SimplePublicKey> get x25519PublicKey async =>
      x25519KeyPair.extractPublicKey();
}
