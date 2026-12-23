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

import javax.net.ssl.SSLException;

/**
 * The peer refused this end's certificate with a fatal TLS alert. In TLS 1.3 a client's handshake
 * is over before the server has checked the client's certificate, so a client can also get this
 * from its first read. Trying again with the same certificate cannot help.
 */
public final class CertificateRefusedException extends SSLException {
  private static final long serialVersionUID = 1L;

  public CertificateRefusedException(final String message, final Throwable cause) {
    super(message, cause);
  }
}
