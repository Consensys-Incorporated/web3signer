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
package tech.pegasys.web3signer.enclave.protocol;

import static tech.pegasys.web3signer.enclave.protocol.ByteVector.check;
import static tech.pegasys.web3signer.enclave.protocol.Protocol.KEY_SETTINGS_SIZE;
import static tech.pegasys.web3signer.enclave.protocol.Protocol.PUBLIC_KEY_SIZE;

import java.io.IOException;
import java.util.Arrays;
import java.util.Optional;

/**
 * What the enclave allows one key to sign, sealed with the key. It is an SSZ container of {@code
 * genesis_validators_root} (Bytes32), {@code genesis_fork_version} (Bytes4), {@code flags} (uint8)
 * and {@code fee_recipient} (Bytes20), 57 bytes.
 *
 * @param genesisValidatorsRoot the only genesis validators root the key signs for
 * @param genesisForkVersion fork version for deposits and builder messages
 * @param flags {@link #ALLOW_VOLUNTARY_EXITS} and {@link #ALLOW_DEPOSITS}
 * @param feeRecipient the only fee recipient the key signs for, or zero for any; read it through
 *     {@link #pinnedFeeRecipient()}
 */
public record KeySettings(
    ByteVector genesisValidatorsRoot,
    ByteVector genesisForkVersion,
    int flags,
    ByteVector feeRecipient) {

  public static final int ALLOW_VOLUNTARY_EXITS = 1;
  public static final int ALLOW_DEPOSITS = 2;

  private static final int KNOWN_FLAGS = ALLOW_VOLUNTARY_EXITS | ALLOW_DEPOSITS;
  private static final int ROOT_SIZE = 32;
  private static final int FORK_VERSION_SIZE = 4;
  private static final int FEE_RECIPIENT_SIZE = 20;

  public KeySettings {
    check(genesisValidatorsRoot, ROOT_SIZE, "genesisValidatorsRoot");
    check(genesisForkVersion, FORK_VERSION_SIZE, "genesisForkVersion");
    check(feeRecipient, FEE_RECIPIENT_SIZE, "feeRecipient");
    if ((flags & ~KNOWN_FLAGS) != 0) {
      throw new IllegalArgumentException("Key settings have unknown flags");
    }
  }

  /**
   * The flags follow from the arguments; a null fee recipient means any.
   *
   * @throws IllegalArgumentException for a zero fee recipient, which would mean any
   */
  public static KeySettings of(
      final byte[] genesisValidatorsRoot,
      final byte[] genesisForkVersion,
      final boolean allowVoluntaryExits,
      final boolean allowDeposits,
      final byte[] feeRecipientOrNull) {
    final ByteVector feeRecipient =
        feeRecipientOrNull != null
            ? ByteVector.of(feeRecipientOrNull, FEE_RECIPIENT_SIZE, "feeRecipient")
            : ByteVector.zeros(FEE_RECIPIENT_SIZE);
    if (feeRecipientOrNull != null && feeRecipient.isZero()) {
      throw new IllegalArgumentException(
          "The fee recipient is the zero address, which means any. Leave it out instead.");
    }
    return new KeySettings(
        ByteVector.of(genesisValidatorsRoot, ROOT_SIZE, "genesisValidatorsRoot"),
        ByteVector.of(genesisForkVersion, FORK_VERSION_SIZE, "genesisForkVersion"),
        (allowVoluntaryExits ? ALLOW_VOLUNTARY_EXITS : 0) | (allowDeposits ? ALLOW_DEPOSITS : 0),
        feeRecipient);
  }

  public boolean allowsVoluntaryExits() {
    return (flags & ALLOW_VOLUNTARY_EXITS) != 0;
  }

  public boolean allowsDeposits() {
    return (flags & ALLOW_DEPOSITS) != 0;
  }

  /** The fee recipient the key is pinned to, empty when any is allowed. */
  public Optional<ByteVector> pinnedFeeRecipient() {
    return feeRecipient.isZero() ? Optional.empty() : Optional.of(feeRecipient);
  }

  public byte[] encode() {
    return write(Ssz.writeContainer()).toBytes();
  }

  public static KeySettings decode(final byte[] body) throws IOException {
    return Ssz.readContainer(body, "key settings", KeySettings::read);
  }

  /** The GCM additional data: the public key followed by the encoded settings. */
  public byte[] additionalData(final byte[] pubKey) {
    if (pubKey.length != PUBLIC_KEY_SIZE) {
      throw new IllegalArgumentException("Public key must be " + PUBLIC_KEY_SIZE + " bytes");
    }
    final byte[] data = Arrays.copyOf(pubKey, PUBLIC_KEY_SIZE + KEY_SETTINGS_SIZE);
    System.arraycopy(encode(), 0, data, PUBLIC_KEY_SIZE, KEY_SETTINGS_SIZE);
    return data;
  }

  Ssz.Writer write(final Ssz.Writer out) {
    return out.vector(genesisValidatorsRoot)
        .vector(genesisForkVersion)
        .uint8(flags)
        .vector(feeRecipient);
  }

  static KeySettings read(final Ssz.Reader in) throws IOException {
    final ByteVector root = in.byteVector(ROOT_SIZE);
    final ByteVector forkVersion = in.byteVector(FORK_VERSION_SIZE);
    final int flags = in.uint8();
    final ByteVector feeRecipient = in.byteVector(FEE_RECIPIENT_SIZE);
    try {
      return new KeySettings(root, forkVersion, flags, feeRecipient);
    } catch (final IllegalArgumentException e) {
      throw new IOException("Malformed key settings: " + e.getMessage());
    }
  }
}
