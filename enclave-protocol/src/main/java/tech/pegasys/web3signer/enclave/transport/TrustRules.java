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
package tech.pegasys.web3signer.enclave.transport;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.CertificateException;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Date;
import java.util.regex.Pattern;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

/**
 * Which client chains the key bundle's trust certificate accepts: the JDK's PKIX trust manager with
 * the trust certificate as its only trust anchor, as a TLS server would decide with that
 * certificate in its trust store, and the trust certificate must be valid. In one place for the
 * enclave signer, which enforces it, {@code provision}, which checks before the key release, and
 * the host's fake signer.
 *
 * <p>So a client certificate that is the trust certificate itself is accepted whatever its
 * extensions; otherwise the chain must lead to the trust certificate, with valid certificates, and
 * a client certificate whose key usage or extended key usage, if it has one, allows TLS client
 * authentication. The JDK checks neither revocation nor the anchor's validity; the expiry of the
 * trust certificate is the one rule added here, so that a certificate stops working when it
 * expires.
 */
public final class TrustRules {
  /**
   * A class name that the JDK puts before the message of a cause, as in {@code a.b.CException: }.
   */
  private static final Pattern QUOTED_EXCEPTION =
      Pattern.compile("(?:[A-Za-z_$][\\w$]*\\.)+[A-Z][\\w$]*(?:Exception|Error): ");

  private final X509Certificate trust;
  private final X509TrustManager pkix;

  public TrustRules(final X509Certificate trust) {
    this.trust = trust;
    try {
      final KeyStore anchors = KeyStore.getInstance("PKCS12");
      anchors.load(null, null);
      anchors.setCertificateEntry("trust", trust);
      final TrustManagerFactory factory = TrustManagerFactory.getInstance("PKIX");
      factory.init(anchors);
      this.pkix = x509(factory.getTrustManagers());
    } catch (final GeneralSecurityException | IOException e) {
      throw new IllegalStateException("The PKIX trust manager is not available", e);
    }
  }

  public X509Certificate trust() {
    return trust;
  }

  /**
   * Why the trust certificate does not accept {@code chain}, the client's own certificate first, or
   * null when it does. The trust certificate's validity is checked at {@code now}; the JDK checks
   * the client chain at the system time.
   */
  public String clientRejection(final X509Certificate[] chain, final Instant now) {
    final String invalid = validity(trust, now);
    if (invalid != null) {
      return invalid;
    }
    if (chain == null || chain.length == 0) {
      return "no client certificate";
    }
    try {
      // a TLS client's authType is not used for the checks
      pkix.checkClientTrusted(chain, "UNKNOWN");
      return null;
    } catch (final CertificateException e) {
      return reason(e);
    }
  }

  /** Why {@code trust} is not valid at {@code now}, or null when it is. */
  public static String validity(final X509Certificate trust, final Instant now) {
    try {
      trust.checkValidity(Date.from(now));
      return null;
    } catch (final CertificateExpiredException e) {
      return "the trust certificate has expired";
    } catch (final CertificateNotYetValidException e) {
      return "the trust certificate is not valid yet";
    }
  }

  private static X509TrustManager x509(final TrustManager[] managers) {
    for (final TrustManager manager : managers) {
      if (manager instanceof X509TrustManager x509) {
        return x509;
      }
    }
    throw new IllegalStateException("The PKIX trust manager factory made no X.509 trust manager");
  }

  /**
   * The messages of {@code e} and its causes, each said once and without the exception class names
   * the JDK quotes, as one line of printable ASCII: for example {@code PKIX path validation failed:
   * validity check failed: NotAfter: ...}. They may quote certificate names that whoever made the
   * certificate chose. An error response cuts it to its size.
   */
  private static String reason(final Throwable e) {
    final StringBuilder said = new StringBuilder();
    for (Throwable cause = e; cause != null; cause = cause.getCause()) {
      if (cause.getMessage() == null) {
        continue;
      }
      final String message = QUOTED_EXCEPTION.matcher(cause.getMessage()).replaceAll("");
      if (said.indexOf(message) >= 0) {
        continue;
      }
      if (!said.isEmpty()) {
        said.append(": ");
      }
      said.append(message);
    }
    if (said.isEmpty()) {
      said.append(e.getClass().getSimpleName());
    }
    final StringBuilder text = new StringBuilder();
    for (int i = 0; i < said.length(); i++) {
      final char c = said.charAt(i);
      text.append(c >= 0x20 && c < 0x7f ? c : '?');
    }
    return text.toString();
  }
}
