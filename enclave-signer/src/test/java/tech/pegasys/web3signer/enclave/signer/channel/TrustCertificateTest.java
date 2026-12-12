/*
 * Copyright 2026 Consensys Incorporated.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on
 * an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations under the License.
 */
package tech.pegasys.web3signer.enclave.signer.channel;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import tech.pegasys.web3signer.enclave.protocol.Messages.SealedTrust;
import tech.pegasys.web3signer.enclave.signer.TestEnvelopes;
import tech.pegasys.web3signer.enclave.signer.channel.TrustCertificate.TrustRejectedException;
import tech.pegasys.web3signer.enclave.transport.Tls;

import java.io.IOException;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Date;
import javax.security.auth.x500.X500Principal;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Test;

class TrustCertificateTest {
  private static final SecureRandom RANDOM = new SecureRandom();
  private static final Instant NOW = Instant.now();
  private static final Instant HOUR_AGO = NOW.minus(Duration.ofHours(1));
  private static final Instant IN_A_DAY = NOW.plus(Duration.ofDays(1));
  private static final int CA_KEY_USAGE = KeyUsage.keyCertSign | KeyUsage.cRLSign;

  private final byte[] dek = TestEnvelopes.randomBytes(32);
  private final TrustCertificate trust = new TrustCertificate();

  private record Issuer(PrivateKey key, X509Certificate certificate) {}

  private static KeyPair keyPair() {
    try {
      final KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
      generator.initialize(new ECGenParameterSpec("secp256r1"), RANDOM);
      return generator.generateKeyPair();
    } catch (final GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }

  /** A self-signed CA, with key usage {@code keyUsage} unless it is null. */
  private static Issuer ca(final Integer keyUsage, final Instant notAfter) {
    final KeyPair keys = keyPair();
    final X500Principal name = new X500Principal("CN=test ca");
    return new Issuer(
        keys.getPrivate(),
        build(name, keys.getPrivate(), name, keys, true, keyUsage, null, notAfter));
  }

  /** A client certificate issued by {@code issuer}, with extended key usage clientAuth. */
  private static X509Certificate client(final Issuer issuer, final boolean ca) {
    final int keyUsage = KeyUsage.digitalSignature | (ca ? KeyUsage.keyCertSign : 0);
    return build(
        issuer.certificate().getSubjectX500Principal(),
        issuer.key(),
        new X500Principal("CN=test client"),
        keyPair(),
        ca,
        keyUsage,
        Tls.CLIENT_AUTH,
        IN_A_DAY);
  }

  private static X509Certificate build(
      final X500Principal issuer,
      final PrivateKey issuerKey,
      final X500Principal subject,
      final KeyPair subjectKeys,
      final boolean ca,
      final Integer keyUsage,
      final String extendedKeyUsage,
      final Instant notAfter) {
    try {
      final X509v3CertificateBuilder builder =
          new JcaX509v3CertificateBuilder(
              issuer,
              new BigInteger(63, RANDOM).add(BigInteger.ONE),
              Date.from(HOUR_AGO),
              Date.from(notAfter),
              subject,
              subjectKeys.getPublic());
      if (ca) {
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
      }
      if (keyUsage != null) {
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(keyUsage));
      }
      if (extendedKeyUsage != null) {
        builder.addExtension(
            Extension.extendedKeyUsage,
            false,
            new ExtendedKeyUsage(
                KeyPurposeId.getInstance(new ASN1ObjectIdentifier(extendedKeyUsage))));
      }
      return new JcaX509CertificateConverter()
          .getCertificate(
              builder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(issuerKey)));
    } catch (final IOException | GeneralSecurityException | OperatorCreationException e) {
      throw new IllegalStateException(e);
    }
  }

  private void assertRejected(
      final SealedTrust sealed, final X509Certificate client, final String message) {
    assertThatThrownBy(() -> trust.load(sealed, dek, client))
        .isInstanceOf(TrustRejectedException.class)
        .hasMessage(message);
  }

  @Test
  void aTagOverTheBareCertificateIsRefused() throws Exception {
    final Issuer ca = ca(CA_KEY_USAGE, IN_A_DAY);
    final X509Certificate client = client(ca, false);
    final byte[] der = ca.certificate().getEncoded();
    assertRejected(
        TestEnvelopes.sealTrust(dek, der, der),
        client,
        "the trust certificate is not sealed under this data key");
    assertThat(trust.isInstalled()).isFalse();

    assertThat(trust.load(TestEnvelopes.sealTrust(dek, ca.certificate()), dek, client)).isTrue();
    assertThat(trust.isInstalled()).isTrue();
  }

  @Test
  void bytesAfterTheCertificateAreRefused() throws Exception {
    final Issuer ca = ca(CA_KEY_USAGE, IN_A_DAY);
    final byte[] der =
        Arrays.copyOf(ca.certificate().getEncoded(), 1 + ca.certificate().getEncoded().length);
    assertRejected(
        TestEnvelopes.sealTrust(dek, der, SealedTrust.additionalData(der)),
        client(ca, false),
        "the trust certificate is not exactly one DER certificate");
    assertThat(trust.isInstalled()).isFalse();
  }

  @Test
  void aCaWhoseKeyUsageDoesNotAllowCertificateSigningIsRefused() throws Exception {
    final Issuer ca = ca(KeyUsage.digitalSignature | KeyUsage.cRLSign, IN_A_DAY);
    assertRejected(
        TestEnvelopes.sealTrust(dek, ca.certificate()),
        client(ca, false),
        "the trust certificate is a CA whose key usage does not allow certificate signing");
    assertThat(trust.isInstalled()).isFalse();

    // without key usage, a CA may sign certificates
    final Issuer noKeyUsage = ca(null, IN_A_DAY);
    assertThat(
            new TrustCertificate()
                .load(
                    TestEnvelopes.sealTrust(dek, noKeyUsage.certificate()),
                    dek,
                    client(noKeyUsage, false)))
        .isTrue();
  }

  @Test
  void aCaTrustCertificateRefusesAClientCertificateThatIsACa() throws Exception {
    final Issuer ca = ca(CA_KEY_USAGE, IN_A_DAY);
    final X509Certificate client = client(ca, false);
    trust.load(TestEnvelopes.sealTrust(dek, ca.certificate()), dek, client);
    assertThat(trust.rejection(client)).isNull();
    assertThat(trust.rejection(client(ca, true)))
        .isEqualTo("client certificate is a CA certificate");
  }

  @Test
  void aTrustCertificateThatDoesNotAcceptTheLoadingClientIsNotInstalled() throws Exception {
    final Issuer ca = ca(CA_KEY_USAGE, IN_A_DAY);
    final X509Certificate otherClient = client(ca(CA_KEY_USAGE, IN_A_DAY), false);
    assertRejected(
        TestEnvelopes.sealTrust(dek, ca.certificate()),
        otherClient,
        "the trust certificate does not accept the client certificate of this connection: client"
            + " certificate is not issued by the trust certificate");
    assertThat(trust.isInstalled()).isFalse();
    // every client is accepted while nothing is installed
    assertThat(trust.rejection(otherClient)).isNull();
  }

  @Test
  void theSameCertificateLoadsAgainAndAnotherOneIsRefused() throws Exception {
    final Issuer ca = ca(CA_KEY_USAGE, IN_A_DAY);
    final X509Certificate client = client(ca, false);
    assertThat(trust.load(TestEnvelopes.sealTrust(dek, ca.certificate()), dek, client)).isTrue();
    assertThat(trust.load(TestEnvelopes.sealTrust(dek, ca.certificate()), dek, client)).isFalse();
    assertRejected(
        TestEnvelopes.sealTrust(dek, client), client, "another trust certificate is installed");
  }

  @Test
  void theTrustCertificateMustBeValidAtEveryCheck() throws Exception {
    // UTCTime has whole seconds: valid for one to two more seconds
    final Issuer ca = ca(CA_KEY_USAGE, Instant.now().plusSeconds(2));
    final X509Certificate client = client(ca, false);
    trust.load(TestEnvelopes.sealTrust(dek, ca.certificate()), dek, client);
    assertThat(trust.rejection(client)).isNull();
    while (!Instant.now().isAfter(ca.certificate().getNotAfter().toInstant())) {
      Thread.sleep(100);
    }
    assertThat(trust.rejection(client)).isEqualTo("the trust certificate has expired");
  }
}
