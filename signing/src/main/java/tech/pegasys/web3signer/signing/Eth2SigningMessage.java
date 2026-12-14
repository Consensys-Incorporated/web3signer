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
package tech.pegasys.web3signer.signing;

import java.util.function.Supplier;

import com.google.common.base.Suppliers;
import org.apache.tuweni.bytes.Bytes;

/** An eth2 message to sign: its signing root, and what the root was computed from. */
public class Eth2SigningMessage {
  private final Bytes signingRoot;
  private final Supplier<Eth2SigningData> data;

  /**
   * @param signingRoot The signing root.
   * @param data What the root was computed from; called at most once, and only for a signer that
   *     needs it, because building it hashes the signed object again.
   */
  public Eth2SigningMessage(final Bytes signingRoot, final Supplier<Eth2SigningData> data) {
    this.signingRoot = signingRoot;
    this.data = Suppliers.memoize(data::get);
  }

  public Bytes signingRoot() {
    return signingRoot;
  }

  public Eth2SigningData data() {
    return data.get();
  }
}
