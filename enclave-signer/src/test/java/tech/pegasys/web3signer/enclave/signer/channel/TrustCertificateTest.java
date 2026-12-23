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
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Date;
import java.util.concurrent.atomic.AtomicReference;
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
  private static final String SERVER_AUTH = "1.3.6.1.5.5.7.3.1";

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
    return ca(keyUsage == null ? null : keyUsage(keyUsage), HOUR_AGO, notAfter);
  }

  /** A self-signed CA, with the key usage extension {@code keyUsage} unless it is null. */
  private static Issuer ca(
      final Extension keyUsage, final Instant notBefore, final Instant notAfter) {
    final KeyPair keys = keyPair();
    final X500Principal name = new X500Principal("CN=test ca");
    return new Issuer(
        keys.getPrivate(),
        build(name, keys.getPrivate(), name, keys, true, keyUsage, null, notBefore, notAfter));
  }

  /** A client certificate issued by {@code issuer}, with extended key usage clientAuth. */
  private static X509Certificate client(final Issuer issuer, final boolean ca) {
    return client(
        issuer,
        ca,
        keyUsage(KeyUsage.digitalSignature | (ca ? KeyUsage.keyCertSign : 0)),
        HOUR_AGO,
        IN_A_DAY);
  }

  private static X509Certificate client(
      final Issuer issuer,
      final boolean ca,
      final Extension keyUsage,
      final Instant notBefore,
      final Instant notAfter) {
    return build(
        issuer.certificate().getSubjectX500Principal(),
        issuer.key(),
        new X500Principal("CN=test client"),
        keyPair(),
        ca,
        keyUsage,
        Tls.CLIENT_AUTH,
        notBefore,
        notAfter);
  }

  /** A critical key usage extension of {@code bits}. */
  private static Extension keyUsage(final int bits) {
    try {
      return new Extension(Extension.keyUsage, true, new KeyUsage(bits).getEncoded());
    } catch (final IOException e) {
      throw new IllegalStateException(e);
    }
  }

  /**
   * A non-critical key usage extension whose value is an INTEGER instead of a BIT STRING: the JDK
   * parses the certificate and returns null from {@code getKeyUsage}, as for no extension.
   */
  private static Extension unreadableKeyUsage() {
    return new Extension(Extension.keyUsage, false, new byte[] {0x02, 0x01, 0x05});
  }

  private static X509Certificate build(
      final X500Principal issuer,
      final PrivateKey issuerKey,
      final X500Principal subject,
      final KeyPair subjectKeys,
      final boolean ca,
      final Extension keyUsage,
      final String extendedKeyUsage,
      final Instant notBefore,
      final Instant notAfter) {
    try {
      final X509v3CertificateBuilder builder =
          new JcaX509v3CertificateBuilder(
              issuer,
              new BigInteger(63, RANDOM).add(BigInteger.ONE),
              Date.from(notBefore),
              Date.from(notAfter),
              subject,
              subjectKeys.getPublic());
      if (ca) {
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
      }
      if (keyUsage != null) {
        builder.addExtension(keyUsage);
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

  private static X509Certificate[] chain(final X509Certificate... certificates) {
    return certificates;
  }

  private void assertRejected(
      final SealedTrust sealed, final X509Certificate client, final String message) {
    assertThatThrownBy(() -> trust.load(sealed, dek, chain(client)))
        .isInstanceOf(TrustRejectedException.class)
        .hasMessage(message);
  }

  /** A CA issued by {@code issuer}, which may issue certificates in turn. */
  private static Issuer intermediate(final Issuer issuer) {
    final KeyPair keys = keyPair();
    return new Issuer(
        keys.getPrivate(),
        build(
            issuer.certificate().getSubjectX500Principal(),
            issuer.key(),
            new X500Principal("CN=test intermediate"),
            keys,
            true,
            keyUsage(CA_KEY_USAGE),
            null,
            HOUR_AGO,
            IN_A_DAY));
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

    assertThat(trust.load(TestEnvelopes.sealTrust(dek, ca.certificate()), dek, chain(client)))
        .isTrue();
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

  /** What {@code openssl req -x509} makes by default: a self-signed certificate marked as a CA. */
  @Test
  void aCertificateMarkedAsACaIsAcceptedAsItsOwnTrustCertificate() throws Exception {
    final Issuer self = ca((Integer) null, IN_A_DAY);
    assertThat(self.certificate().getBasicConstraints()).isNotNegative();
    assertThat(
            trust.load(
                TestEnvelopes.sealTrust(dek, self.certificate()), dek, chain(self.certificate())))
        .isTrue();
    assertThat(trust.rejection(chain(self.certificate()))).isNull();
  }

  @Test
  void aCaWhoseKeyUsageDoesNotAllowCertificateSigningAcceptsOnlyItself() throws Exception {
    final Issuer ca = ca(KeyUsage.digitalSignature | KeyUsage.cRLSign, IN_A_DAY);
    trust.load(TestEnvelopes.sealTrust(dek, ca.certificate()), dek, chain(ca.certificate()));
    assertThat(trust.rejection(chain(ca.certificate()))).isNull();
    assertThat(trust.rejection(chain(client(ca, false))))
        .contains("does not have keyCertSign bit set in KeyUsage extension");
  }

  @Test
  void aClientCertificateThatIsACaIsAccepted() throws Exception {
    final Issuer ca = ca(CA_KEY_USAGE, IN_A_DAY);
    trust.load(TestEnvelopes.sealTrust(dek, ca.certificate()), dek, chain(client(ca, false)));
    assertThat(trust.rejection(chain(client(ca, true)))).isNull();
  }

  @Test
  void aClientCertificateIssuedThroughAnIntermediateIsAccepted() throws Exception {
    final Issuer ca = ca(CA_KEY_USAGE, IN_A_DAY);
    final Issuer intermediate = intermediate(ca);
    final X509Certificate[] viaIntermediate =
        chain(client(intermediate, false), intermediate.certificate());
    assertThat(trust.load(TestEnvelopes.sealTrust(dek, ca.certificate()), dek, viaIntermediate))
        .isTrue();
    assertThat(trust.rejection(viaIntermediate)).isNull();
    // without the intermediate, the chain does not reach the trust certificate
    assertThat(trust.rejection(chain(viaIntermediate[0]))).isNotNull();
  }

  @Test
  void aClientCertificateForAnotherPurposeIsRefused() throws Exception {
    final Issuer ca = ca(CA_KEY_USAGE, IN_A_DAY);
    trust.load(TestEnvelopes.sealTrust(dek, ca.certificate()), dek, chain(client(ca, false)));
    final X509Certificate serverOnly =
        build(
            ca.certificate().getSubjectX500Principal(),
            ca.key(),
            new X500Principal("CN=test server"),
            keyPair(),
            false,
            keyUsage(KeyUsage.digitalSignature),
            SERVER_AUTH,
            HOUR_AGO,
            IN_A_DAY);
    assertThat(trust.rejection(chain(serverOnly)))
        .isEqualTo("Extended key usage does not permit use for TLS client authentication");
  }

  @Test
  void aClientCertificateWhoseKeyUsageDoesNotAllowSignaturesIsRefused() throws Exception {
    final Issuer ca = ca(CA_KEY_USAGE, IN_A_DAY);
    trust.load(TestEnvelopes.sealTrust(dek, ca.certificate()), dek, chain(client(ca, false)));
    final X509Certificate keyEnciphermentOnly =
        client(ca, false, keyUsage(KeyUsage.keyEncipherment), HOUR_AGO, IN_A_DAY);
    assertThat(trust.rejection(chain(keyEnciphermentOnly)))
        .isEqualTo("KeyUsage does not allow digital signatures");
  }

  @Test
  void anExpiredClientCertificateIsRefused() throws Exception {
    final Issuer ca = ca(CA_KEY_USAGE, IN_A_DAY);
    trust.load(TestEnvelopes.sealTrust(dek, ca.certificate()), dek, chain(client(ca, false)));
    final X509Certificate expired =
        client(
            ca,
            false,
            keyUsage(KeyUsage.digitalSignature),
            HOUR_AGO.minus(Duration.ofDays(1)),
            HOUR_AGO);
    assertThat(trust.rejection(chain(expired)))
        .startsWith("PKIX path validation failed: validity check failed: NotAfter: ");
  }

  @Test
  void aTrustCertificateThatDoesNotAcceptTheLoadingClientIsNotInstalled() throws Exception {
    final Issuer ca = ca(CA_KEY_USAGE, IN_A_DAY);
    final X509Certificate otherClient = client(ca(CA_KEY_USAGE, IN_A_DAY), false);
    assertThatThrownBy(
            () ->
                trust.load(TestEnvelopes.sealTrust(dek, ca.certificate()), dek, chain(otherClient)))
        .isInstanceOf(TrustRejectedException.class)
        .hasMessageStartingWith(
            "the trust certificate does not accept the client certificate of this connection: ");
    assertThat(trust.isInstalled()).isFalse();
    // every client is accepted while nothing is installed
    assertThat(trust.rejection(chain(otherClient))).isNull();
  }

  @Test
  void theSameCertificateLoadsAgainAndAnotherOneIsRefused() throws Exception {
    final Issuer ca = ca(CA_KEY_USAGE, IN_A_DAY);
    final X509Certificate client = client(ca, false);
    assertThat(trust.load(TestEnvelopes.sealTrust(dek, ca.certificate()), dek, chain(client)))
        .isTrue();
    assertThat(trust.load(TestEnvelopes.sealTrust(dek, ca.certificate()), dek, chain(client)))
        .isFalse();
    assertRejected(
        TestEnvelopes.sealTrust(dek, client), client, "another trust certificate is installed");
  }

  @Test
  void anExpiredCertificateIsNotAcceptedAsItsOwnTrustCertificate() throws Exception {
    final Issuer expired = ca(keyUsage(CA_KEY_USAGE), HOUR_AGO.minus(Duration.ofDays(1)), HOUR_AGO);
    assertRejected(
        TestEnvelopes.sealTrust(dek, expired.certificate()),
        expired.certificate(),
        "the trust certificate has expired");
    assertThat(trust.isInstalled()).isFalse();
  }

  @Test
  void theTrustCertificateMustBeValidAtEveryCheck() throws Exception {
    // the certificates and the clock start from the same instant, whatever the wall clock does
    final Issuer ca = ca(CA_KEY_USAGE, NOW.plusSeconds(60));
    final X509Certificate client = client(ca, false);
    final AtomicReference<Instant> now = new AtomicReference<>(NOW);
    final TrustCertificate clocked = new TrustCertificate(clockOf(now));
    clocked.load(TestEnvelopes.sealTrust(dek, ca.certificate()), dek, chain(client));
    assertThat(clocked.rejection(chain(client))).isNull();
    now.set(ca.certificate().getNotAfter().toInstant().plusSeconds(1));
    assertThat(clocked.rejection(chain(client))).isEqualTo("the trust certificate has expired");
  }

  /** The JDK reads a key usage extension it cannot parse as none, which allows every use. */
  @Test
  void aKeyUsageThatDoesNotParseCountsAsNone() throws Exception {
    final Issuer unreadable = ca(unreadableKeyUsage(), HOUR_AGO, IN_A_DAY);
    assertThat(unreadable.certificate().getKeyUsage()).isNull();
    final X509Certificate client = client(unreadable, false);
    assertThat(
            trust.load(TestEnvelopes.sealTrust(dek, unreadable.certificate()), dek, chain(client)))
        .isTrue();
    assertThat(
            trust.rejection(
                chain(client(unreadable, false, unreadableKeyUsage(), HOUR_AGO, IN_A_DAY))))
        .isNull();
  }

  /** A refusal can quote a certificate name: it reaches the log and the host as one line. */
  @Test
  void aRefusalThatQuotesACertificateNameStaysOnOneLine() throws Exception {
    final KeyPair keys = keyPair();
    final X500Principal name = new X500Principal("CN=line one\nline two");
    final Issuer noCertSign =
        new Issuer(
            keys.getPrivate(),
            build(
                name,
                keys.getPrivate(),
                name,
                keys,
                true,
                keyUsage(KeyUsage.digitalSignature),
                null,
                HOUR_AGO,
                IN_A_DAY));
    trust.load(
        TestEnvelopes.sealTrust(dek, noCertSign.certificate()),
        dek,
        chain(noCertSign.certificate()));
    final String rejection = trust.rejection(chain(client(noCertSign, false)));
    assertThat(rejection).contains("line one").doesNotContain("\n").matches("[ -~]*");
  }

  /** A clock that reads {@code now}. */
  private static Clock clockOf(final AtomicReference<Instant> now) {
    return new Clock() {
      @Override
      public ZoneId getZone() {
        return ZoneOffset.UTC;
      }

      @Override
      public Clock withZone(final ZoneId zone) {
        return this;
      }

      @Override
      public Instant instant() {
        return now.get();
      }
    };
  }
}
