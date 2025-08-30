import 'dart:convert';
import 'package:cryptography/cryptography.dart';
import 'identity.dart';

class PreKeyBundle {
  final SimplePublicKey identityKey;
  final SimplePublicKey identityKeyX25519;
  final SimplePublicKey signedPreKey;
  final List<SimplePublicKey> oneTimePreKeys;
  final List<int> signedPreKeySignature;

  PreKeyBundle({
    required this.identityKey,
    required this.identityKeyX25519,
    required this.signedPreKey,
    required this.oneTimePreKeys,
    required this.signedPreKeySignature,
  });

  Map<String, dynamic> toJson() => {
        'ik': base64Encode(identityKey.bytes),
        'ikx': base64Encode(identityKeyX25519.bytes),
        'spk': base64Encode(signedPreKey.bytes),
        'opk': oneTimePreKeys.map((k) => base64Encode(k.bytes)).toList(),
        'spkSig': base64Encode(signedPreKeySignature),
      };

  static PreKeyBundle fromJson(Map<String, dynamic> j) => PreKeyBundle(
        identityKey: SimplePublicKey(
          base64Decode(j['ik']),
          type: KeyPairType.ed25519,
        ),
        identityKeyX25519: SimplePublicKey(
          base64Decode(j['ikx']),
          type: KeyPairType.x25519,
        ),
        signedPreKey: SimplePublicKey(
          base64Decode(j['spk']),
          type: KeyPairType.x25519,
        ),
        oneTimePreKeys: (j['opk'] as List)
            .map((e) =>
                SimplePublicKey(base64Decode(e), type: KeyPairType.x25519))
            .toList(),
        signedPreKeySignature: base64Decode(j['spkSig']),
      );
}

class PreKeysSecret {
  final SimpleKeyPair signedPreKeyPair;
  final List<SimpleKeyPair> oneTimePreKeyPairs;
  const PreKeysSecret({
    required this.signedPreKeyPair,
    required this.oneTimePreKeyPairs,
  });
}

class PreKeys {
  static Future<(PreKeyBundle, PreKeysSecret)> generate({
    required Identity identity,
    int count = 100,
  }) async {
    final ed = Ed25519();
    final x = X25519();

    final spk = await x.newKeyPair();
    final spkPub = await spk.extractPublicKey();
    final spkSig = await ed.sign(
      spkPub.bytes,
      keyPair: identity.ed25519KeyPair,
    );

    final opkPairs = <SimpleKeyPair>[];
    final opkPubs = <SimplePublicKey>[];
    for (var i = 0; i < count; i++) {
      final kp = await x.newKeyPair();
      opkPairs.add(kp);
      opkPubs.add(await kp.extractPublicKey());
    }

    final bundle = PreKeyBundle(
      identityKey: await identity.ed25519PublicKey,
      identityKeyX25519: await identity.x25519PublicKey,
      signedPreKey: spkPub,
      oneTimePreKeys: opkPubs,
      signedPreKeySignature: spkSig.bytes,
    );

    final secret = PreKeysSecret(
      signedPreKeyPair: spk,
      oneTimePreKeyPairs: opkPairs,
    );

    return (bundle, secret);
  }
}
