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
package tech.pegasys.web3signer.enclave.signer;

import tech.pegasys.web3signer.enclave.protocol.Protocol;
import tech.pegasys.web3signer.enclave.signer.aws.KmsDekUnwrapper;
import tech.pegasys.web3signer.enclave.signer.dev.DevEvidenceProvider;
import tech.pegasys.web3signer.enclave.signer.keys.Blst;
import tech.pegasys.web3signer.enclave.transport.EnclaveAddress;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.Map;

/** An enclave signer with the dev platform on {@code tcp:127.0.0.1:<free port>}, in this JVM. */
public final class InProcessEnclaveSigner implements AutoCloseable {
  /** The blob formats a signer under test opens: what the enclave image supports. */
  public static final Map<Integer, DekUnwrapper> UNWRAPPERS =
      Map.of(Protocol.BLOB_FORMAT_CMS, new KmsDekUnwrapper());

  private static final Blst BLST = new Blst(BlstTestLibrary.path());

  private final SignerContext context;
  private final SignerServer server;

  public InProcessEnclaveSigner() {
    context =
        SignerContext.create(
            BLST, new DevEvidenceProvider(), UNWRAPPERS, Protocol.PLATFORM_DEV, "test");
    try {
      server = new SignerServer(EnclaveAddress.parseListen("tcp:127.0.0.1:0").listen(), context);
    } catch (final IOException e) {
      throw new UncheckedIOException(e);
    }
    server.start();
  }

  public EnclaveAddress address() {
    return server.address();
  }

  public SignerContext context() {
    return context;
  }

  @Override
  public void close() {
    server.close();
  }
}
