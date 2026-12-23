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
package tech.pegasys.web3signer.signing.config;

import tech.pegasys.web3signer.enclave.transport.Tls;
import tech.pegasys.web3signer.signing.secp256k1.common.PasswordFileUtil;

import java.io.IOException;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.UnrecoverableEntryException;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

/**
 * TLS contexts of the host's connections to the enclave signer.
 *
 * <ul>
 *   <li>{@link #webSigner}: Web3Signer presents its client certificate and accepts only the enclave
 *       key in the public key file, read again at every handshake, so that provisioning after an
 *       enclave restart needs no Web3Signer restart.
 *   <li>{@link #provisioner}: {@code web3signer enclave provision} presents its client certificate
 *       and accepts any enclave key, which it then checks against the attestation document. {@code
 *       web3signer enclave status} does the same, and only asks for {@code STATUS}.
 * </ul>
 */
public final class EnclaveTlsContexts {

  private EnclaveTlsContexts() {}

  /**
   * Presents the client certificate of the keystore and accepts the enclave key in {@code
   * enclavePublicKeyFile}, which need not exist yet.
   *
   * @throws IllegalArgumentException when the keystore does not load, does not hold exactly one
   *     private key with an X.509 certificate chain, or its certificate is not valid now
   */
  public static SSLContext webSigner(
      final Path keyStoreFile, final Path keyStorePasswordFile, final Path enclavePublicKeyFile) {
    return Tls.context(
        keyManagers(keyStoreFile, load(keyStoreFile, keyStorePasswordFile)),
        Tls.serverTrust(chain -> checkPinnedEnclave(enclavePublicKeyFile, chain)),
        null);
  }

  /**
   * Presents the client certificate of the keystore and accepts any enclave key.
   *
   * @throws IllegalArgumentException when the keystore does not load, does not hold exactly one
   *     private key with an X.509 certificate chain, or its certificate is not valid now
   */
  public static SSLContext provisioner(final Path keyStoreFile, final Path keyStorePasswordFile) {
    return provisionerWithChain(keyStoreFile, keyStorePasswordFile).context();
  }

  /**
   * A {@link #provisioner} context and the client chain it presents, its own certificate first,
   * from one load of the keystore, so that a caller checks the chain that the context presents.
   *
   * @throws IllegalArgumentException as {@link #provisioner}
   */
  public static Provisioner provisionerWithChain(
      final Path keyStoreFile, final Path keyStorePasswordFile) {
    final ClientKeyStore loaded = load(keyStoreFile, keyStorePasswordFile);
    return new Provisioner(
        Tls.context(
            keyManagers(keyStoreFile, loaded),
            Tls.serverTrust(EnclaveTlsContexts::checkAnyEnclave),
            null),
        loaded.chain().clone());
  }

  /** A provisioner's TLS context, and the client chain it presents. */
  @SuppressWarnings("ArrayRecordComponent")
  public record Provisioner(SSLContext context, X509Certificate[] clientChain) {}

  /** A keystore, its password, and the chain of its one client identity. */
  @SuppressWarnings("ArrayRecordComponent")
  private record ClientKeyStore(KeyStore keyStore, char[] password, X509Certificate[] chain) {}

  private static KeyManager[] keyManagers(final Path file, final ClientKeyStore loaded) {
    try {
      final KeyManagerFactory factory = KeyManagerFactory.getInstance("PKIX");
      factory.init(loaded.keyStore(), loaded.password());
      return factory.getKeyManagers();
    } catch (final GeneralSecurityException e) {
      throw cannotLoad(file, e);
    }
  }

  /**
   * Loads a PKCS#12 or JKS keystore, detected from the file, that holds exactly one client
   * identity, whose certificate is valid now. The enclave names no CA in its certificate request,
   * so with several identities the JDK would choose one by its own rules.
   */
  private static ClientKeyStore load(final Path file, final Path passwordFile) {
    final KeyStore keyStore;
    final char[] password;
    try {
      password = PasswordFileUtil.readPasswordFromFile(passwordFile).toCharArray();
      // reports a missing file with an IllegalArgumentException
      keyStore = KeyStore.getInstance(file.toFile(), password);
    } catch (final IOException | GeneralSecurityException | IllegalArgumentException e) {
      throw cannotLoad(file, e);
    }
    final Map<String, X509Certificate[]> identities;
    try {
      identities = clientIdentities(keyStore, password);
    } catch (final KeyStoreException e) {
      throw cannotLoad(file, e);
    }
    if (identities.isEmpty()) {
      throw new IllegalArgumentException(
          "TLS keystore "
              + file
              + " holds no private key with an X.509 certificate chain that its password"
              + " opens");
    }
    if (identities.size() > 1) {
      throw new IllegalArgumentException(
          "TLS keystore "
              + file
              + " holds "
              + identities.size()
              + " private keys with an X.509 certificate chain ("
              + String.join(", ", identities.keySet())
              + "): keep only the client certificate's, since the enclave does not say which to"
              + " present");
    }
    final X509Certificate[] chain = identities.values().iterator().next();
    final X509Certificate certificate = chain[0];
    try {
      certificate.checkValidity();
    } catch (final CertificateExpiredException | CertificateNotYetValidException e) {
      throw new IllegalArgumentException(
          "TLS keystore "
              + file
              + ": the client certificate is not valid now (valid "
              + certificate.getNotBefore().toInstant()
              + " to "
              + certificate.getNotAfter().toInstant()
              + ")");
    }
    return new ClientKeyStore(keyStore, password, chain);
  }

  /**
   * The entries that can serve as the client identity, by alias, with the first certificate of
   * their chain: a private key that the keystore password opens, with an X.509 certificate chain. A
   * secret key entry, a private key without a chain or one under another password would leave the
   * key manager without a certificate to present.
   */
  private static Map<String, X509Certificate[]> clientIdentities(
      final KeyStore keyStore, final char[] password) throws KeyStoreException {
    final KeyStore.PasswordProtection protection = new KeyStore.PasswordProtection(password);
    final Map<String, X509Certificate[]> identities = new LinkedHashMap<>();
    for (final String alias : Collections.list(keyStore.aliases())) {
      if (!keyStore.entryInstanceOf(alias, KeyStore.PrivateKeyEntry.class)) {
        continue;
      }
      final KeyStore.Entry entry;
      try {
        entry = keyStore.getEntry(alias, protection);
      } catch (final UnrecoverableEntryException | NoSuchAlgorithmException e) {
        continue;
      }
      if (entry instanceof KeyStore.PrivateKeyEntry privateKeyEntry
          && isX509Chain(privateKeyEntry.getCertificateChain())) {
        identities.put(
            alias,
            Arrays.stream(privateKeyEntry.getCertificateChain())
                .map(X509Certificate.class::cast)
                .toArray(X509Certificate[]::new));
      }
    }
    return identities;
  }

  private static boolean isX509Chain(final Certificate[] chain) {
    return chain != null
        && chain.length > 0
        && Arrays.stream(chain).allMatch(X509Certificate.class::isInstance);
  }

  private static IllegalArgumentException cannotLoad(final Path file, final Exception e) {
    final String reason = e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
    return new IllegalArgumentException("Cannot load TLS keystore " + file + ": " + reason, e);
  }

  /** Accepts the enclave key in the public key file, read again for every handshake. */
  private static void checkPinnedEnclave(
      final Path enclavePublicKeyFile, final X509Certificate[] chain) throws CertificateException {
    final byte[] pinned;
    try {
      pinned = EnclavePublicKeyFile.read(enclavePublicKeyFile);
    } catch (final NoSuchFileException e) {
      // no cause: the log shows the root cause's message, and this one is the actionable text
      throw new CertificateException(
          "no enclave signer public key in "
              + enclavePublicKeyFile
              + ": provision the enclave first");
    } catch (final IOException e) {
      throw new CertificateException(
          "no enclave signer public key in "
              + enclavePublicKeyFile
              + ": provision the enclave first",
          e);
    }
    if (chain == null
        || chain.length == 0
        || !Arrays.equals(pinned, chain[0].getPublicKey().getEncoded())) {
      throw new CertificateException(
          "the enclave signer's TLS key differs from "
              + enclavePublicKeyFile
              + ": the enclave restarted and was not provisioned again, or something else"
              + " answered");
    }
  }

  /** Accepts any enclave key; the caller checks it otherwise, or needs no secret from it. */
  private static void checkAnyEnclave(final X509Certificate[] chain) throws CertificateException {
    if (chain == null || chain.length == 0) {
      throw new CertificateException("the enclave signer presented no certificate");
    }
  }
}
