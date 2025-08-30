import 'package:cryptography/cryptography.dart';
import 'models.dart';
import 'identity.dart';
import 'prekeys.dart';
import 'utils.dart';
import 'packet.dart';
import 'session.dart';

class SessionX3DH {
  final Session session;
  final Packet initPacket;

  SessionX3DH._(this.session, this.initPacket);

  static Future<SessionX3DH> initiate({
    required Identity myIdentity,
    required PreKeyBundle peerBundle,
    required AeadAlgorithm aead,
    SessionOptions options = const SessionOptions(),
    SimplePublicKey? oneTimePreKeyUsed,
  }) async {
    final ok = await Ed25519().verify(
      peerBundle.signedPreKey.bytes,
      signature: Signature(
        peerBundle.signedPreKeySignature,
        publicKey: peerBundle.identityKey,
      ),
    );
    if (!ok) throw StateError('Invalid signed pre-key signature');

    final ek = await X25519().newKeyPair();
    final ekPub = await ek.extractPublicKey();

    final dh1 = await X25519().sharedSecretKey(
      keyPair: myIdentity.x25519KeyPair,
      remotePublicKey: peerBundle.signedPreKey,
    );
    final dh2 = await X25519().sharedSecretKey(
      keyPair: ek,
      remotePublicKey: peerBundle.identityKeyX25519,
    );
    final dh3 = await X25519().sharedSecretKey(
      keyPair: ek,
      remotePublicKey: peerBundle.signedPreKey,
    );

    SecretKey? dh4;
    if (oneTimePreKeyUsed != null) {
      dh4 = await X25519().sharedSecretKey(
        keyPair: ek,
        remotePublicKey: oneTimePreKeyUsed,
      );
    }

    final rootKey = await hkdfConcat([dh1, dh2, dh3, if (dh4 != null) dh4], 'x3dh/root');
    final sendChain = await hkdfLabel(rootKey, 'x3dh/send');
    final recvChain = await hkdfLabel(rootKey, 'x3dh/recv');

    final initPacket = Packet(
      alg: aead,
      counter: 0,
      nonce: List<int>.filled(12, 0),
      ephemeralPublicKey: ekPub.bytes,
      ciphertext: const [],
    );

    final sess = Session(
      rootKey: rootKey,
      sendChainKey: sendChain,
      recvChainKey: recvChain,
      peerStaticX25519: peerBundle.signedPreKey,
      localX25519KeyPair: myIdentity.x25519KeyPair,
      aead: aead,
      options: options,
    );

    return SessionX3DH._(sess, initPacket);
  }

  static Future<Session> responder({
    required Identity myIdentity,
    required (PreKeyBundle bundle, PreKeysSecret secret) localPreKeys,
    required Packet receivedInitPacket,
    required SimplePublicKey initiatorStaticX25519,
    AeadAlgorithm aead = AeadAlgorithm.chacha20Poly1305,
    SessionOptions options = const SessionOptions(),
    SimpleKeyPair? oneTimePreKeyUsed,
  }) async {
    final bundle = localPreKeys.$1;
    final secret = localPreKeys.$2;

    final ok = await Ed25519().verify(
      bundle.signedPreKey.bytes,
      signature: Signature(
        bundle.signedPreKeySignature,
        publicKey: bundle.identityKey,
      ),
    );
    if (!ok) throw StateError('Invalid signed pre-key signature');

    final ekPub = SimplePublicKey(
      receivedInitPacket.ephemeralPublicKey,
      type: KeyPairType.x25519,
    );

    final dh1 = await X25519().sharedSecretKey(
      keyPair: secret.signedPreKeyPair,
      remotePublicKey: initiatorStaticX25519,
    );
    final dh2 = await X25519().sharedSecretKey(
      keyPair: myIdentity.x25519KeyPair,
      remotePublicKey: ekPub,
    );
    final dh3 = await X25519().sharedSecretKey(
      keyPair: secret.signedPreKeyPair,
      remotePublicKey: ekPub,
    );

    SecretKey? dh4;
    if (oneTimePreKeyUsed != null) {
      dh4 = await X25519().sharedSecretKey(
        keyPair: oneTimePreKeyUsed,
        remotePublicKey: ekPub,
      );
    }

    final rootKey = await hkdfConcat([dh1, dh2, dh3, if (dh4 != null) dh4], 'x3dh/root');

    final sendChain = await hkdfLabel(rootKey, 'x3dh/recv');
    final recvChain = await hkdfLabel(rootKey, 'x3dh/send');

    return Session(
      rootKey: rootKey,
      sendChainKey: sendChain,
      recvChainKey: recvChain,
      peerStaticX25519: initiatorStaticX25519,
      localX25519KeyPair: secret.signedPreKeyPair,
      aead: aead,
      options: options,
    );
  }
}
