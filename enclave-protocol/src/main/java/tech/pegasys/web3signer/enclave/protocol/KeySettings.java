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

import static tech.pegasys.web3signer.enclave.protocol.Protocol.KEY_SETTINGS_SIZE;
import static tech.pegasys.web3signer.enclave.protocol.Protocol.PUBLIC_KEY_SIZE;

import java.io.IOException;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Objects;
import java.util.Optional;

/**
 * What the enclave allows one key to sign, sealed with the key. It is an SSZ container of {@code
 * genesis_validators_root} (Bytes32), {@code genesis_fork_version} (Bytes4), {@code flags} (uint8)
 * and {@code fee_recipient} (Bytes20), 57 bytes. The arrays are copied in and out.
 *
 * @param genesisValidatorsRoot the only genesis validators root the key signs for
 * @param genesisForkVersion fork version for deposits and builder messages
 * @param flags {@link #ALLOW_VOLUNTARY_EXITS}, {@link #ALLOW_DEPOSITS} and {@link
 *     #FEE_RECIPIENT_SET}
 * @param feeRecipientBytes zero unless the flag is set, so read it through {@link #feeRecipient()}
 */
@SuppressWarnings("ArrayRecordComponent")
public record KeySettings(
    byte[] genesisValidatorsRoot, byte[] genesisForkVersion, int flags, byte[] feeRecipientBytes) {

  public static final int ALLOW_VOLUNTARY_EXITS = 1;
  public static final int ALLOW_DEPOSITS = 2;
  public static final int FEE_RECIPIENT_SET = 4;

  private static final int KNOWN_FLAGS = ALLOW_VOLUNTARY_EXITS | ALLOW_DEPOSITS | FEE_RECIPIENT_SET;
  private static final int ROOT_SIZE = 32;
  private static final int FORK_VERSION_SIZE = 4;
  private static final int FEE_RECIPIENT_SIZE = 20;

  public KeySettings {
    Objects.requireNonNull(genesisValidatorsRoot, "genesisValidatorsRoot");
    Objects.requireNonNull(genesisForkVersion, "genesisForkVersion");
    Objects.requireNonNull(feeRecipientBytes, "feeRecipientBytes");
    if (genesisValidatorsRoot.length != ROOT_SIZE
        || genesisForkVersion.length != FORK_VERSION_SIZE
        || feeRecipientBytes.length != FEE_RECIPIENT_SIZE) {
      throw new IllegalArgumentException("Key settings have wrong field sizes");
    }
    if ((flags & ~KNOWN_FLAGS) != 0) {
      throw new IllegalArgumentException("Key settings have unknown flags");
    }
    if ((flags & FEE_RECIPIENT_SET) == 0 && !isZero(feeRecipientBytes)) {
      throw new IllegalArgumentException("Key settings have a fee recipient without its flag");
    }
    genesisValidatorsRoot = genesisValidatorsRoot.clone();
    genesisForkVersion = genesisForkVersion.clone();
    feeRecipientBytes = feeRecipientBytes.clone();
  }

  /** The flags follow from the arguments; a null fee recipient means none is set. */
  public static KeySettings of(
      final byte[] genesisValidatorsRoot,
      final byte[] genesisForkVersion,
      final boolean allowVoluntaryExits,
      final boolean allowDeposits,
      final byte[] feeRecipientOrNull) {
    final int flags =
        (allowVoluntaryExits ? ALLOW_VOLUNTARY_EXITS : 0)
            | (allowDeposits ? ALLOW_DEPOSITS : 0)
            | (feeRecipientOrNull != null ? FEE_RECIPIENT_SET : 0);
    return new KeySettings(
        genesisValidatorsRoot,
        genesisForkVersion,
        flags,
        feeRecipientOrNull != null ? feeRecipientOrNull : new byte[FEE_RECIPIENT_SIZE]);
  }

  public boolean allowsVoluntaryExits() {
    return (flags & ALLOW_VOLUNTARY_EXITS) != 0;
  }

  public boolean allowsDeposits() {
    return (flags & ALLOW_DEPOSITS) != 0;
  }

  /** The fee recipient, empty when the key has none. */
  public Optional<byte[]> feeRecipient() {
    return (flags & FEE_RECIPIENT_SET) != 0
        ? Optional.of(feeRecipientBytes.clone())
        : Optional.empty();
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
    return out.vector(genesisValidatorsRoot, ROOT_SIZE)
        .vector(genesisForkVersion, FORK_VERSION_SIZE)
        .uint8(flags)
        .vector(feeRecipientBytes, FEE_RECIPIENT_SIZE);
  }

  static KeySettings read(final Ssz.Reader in) throws IOException {
    final byte[] root = in.vector(ROOT_SIZE);
    final byte[] forkVersion = in.vector(FORK_VERSION_SIZE);
    final int flags = in.uint8();
    final byte[] feeRecipientBytes = in.vector(FEE_RECIPIENT_SIZE);
    try {
      return new KeySettings(root, forkVersion, flags, feeRecipientBytes);
    } catch (final IllegalArgumentException e) {
      throw new IOException("Malformed key settings: " + e.getMessage());
    }
  }

  @Override
  public byte[] genesisValidatorsRoot() {
    return genesisValidatorsRoot.clone();
  }

  @Override
  public byte[] genesisForkVersion() {
    return genesisForkVersion.clone();
  }

  @Override
  public byte[] feeRecipientBytes() {
    return feeRecipientBytes.clone();
  }

  // by content: the record default compares the arrays by identity
  @Override
  public boolean equals(final Object other) {
    return other instanceof KeySettings that
        && Arrays.equals(genesisValidatorsRoot, that.genesisValidatorsRoot)
        && Arrays.equals(genesisForkVersion, that.genesisForkVersion)
        && flags == that.flags
        && Arrays.equals(feeRecipientBytes, that.feeRecipientBytes);
  }

  @Override
  public int hashCode() {
    return Objects.hash(
        Arrays.hashCode(genesisValidatorsRoot),
        Arrays.hashCode(genesisForkVersion),
        flags,
        Arrays.hashCode(feeRecipientBytes));
  }

  @Override
  public String toString() {
    return "KeySettings[genesisValidatorsRoot=0x"
        + HexFormat.of().formatHex(genesisValidatorsRoot)
        + ", genesisForkVersion=0x"
        + HexFormat.of().formatHex(genesisForkVersion)
        + ", flags="
        + flags
        + "]";
  }

  private static boolean isZero(final byte[] value) {
    for (final byte b : value) {
      if (b != 0) {
        return false;
      }
    }
    return true;
  }
}
