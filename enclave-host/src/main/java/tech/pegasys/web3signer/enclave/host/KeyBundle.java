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
package tech.pegasys.web3signer.enclave.host;

import tech.pegasys.web3signer.enclave.protocol.Messages.SealedKey;

import java.util.Arrays;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * A sealed key bundle: BLS secrets encrypted under one data key, and the data key wrapped by a key
 * release provider. Holds no plaintext secret. Anything that can be built can be written and read
 * back by {@link KeyBundleFile}.
 *
 * @param dek the wrapped data key
 * @param network the network every key is sealed for
 * @param keys the sealed keys
 */
public record KeyBundle(Dek dek, Network network, List<SealedKey> keys) {

  public KeyBundle {
    Objects.requireNonNull(dek, "dek");
    Objects.requireNonNull(network, "network");
    keys = List.copyOf(Objects.requireNonNull(keys, "keys"));
    final Set<String> pubKeys = new HashSet<>();
    for (final SealedKey key : keys) {
      final String pubKey = HexFormat.of().formatHex(key.pubKey());
      if (!pubKeys.add(pubKey)) {
        throw new IllegalArgumentException(
            "Key bundle holds public key 0x" + pubKey + " more than once");
      }
      if (!Arrays.equals(key.settings().genesisValidatorsRoot(), network.genesisValidatorsRoot())
          || !Arrays.equals(key.settings().genesisForkVersion(), network.genesisForkVersion())) {
        throw new IllegalArgumentException(
            "Key bundle holds public key 0x" + pubKey + " sealed for another network");
      }
    }
  }

  /**
   * The network a bundle is for. The arrays are copied in and out.
   *
   * @param genesisValidatorsRoot 32 bytes
   * @param genesisForkVersion 4 bytes
   */
  @SuppressWarnings("ArrayRecordComponent")
  public record Network(byte[] genesisValidatorsRoot, byte[] genesisForkVersion) {
    public Network {
      Objects.requireNonNull(genesisValidatorsRoot, "genesisValidatorsRoot");
      Objects.requireNonNull(genesisForkVersion, "genesisForkVersion");
      if (genesisValidatorsRoot.length != 32) {
        throw new IllegalArgumentException("The genesis validators root must be 32 bytes");
      }
      if (genesisForkVersion.length != 4) {
        throw new IllegalArgumentException("The genesis fork version must be 4 bytes");
      }
      genesisValidatorsRoot = genesisValidatorsRoot.clone();
      genesisForkVersion = genesisForkVersion.clone();
    }

    @Override
    public byte[] genesisValidatorsRoot() {
      return genesisValidatorsRoot.clone();
    }

    @Override
    public byte[] genesisForkVersion() {
      return genesisForkVersion.clone();
    }

    // by content: the record default compares the arrays by identity
    @Override
    public boolean equals(final Object other) {
      return other instanceof Network that
          && Arrays.equals(genesisValidatorsRoot, that.genesisValidatorsRoot)
          && Arrays.equals(genesisForkVersion, that.genesisForkVersion);
    }

    @Override
    public int hashCode() {
      return 31 * Arrays.hashCode(genesisValidatorsRoot) + Arrays.hashCode(genesisForkVersion);
    }

    @Override
    public String toString() {
      return "Network[genesisValidatorsRoot=0x"
          + HexFormat.of().formatHex(genesisValidatorsRoot)
          + ", genesisForkVersion=0x"
          + HexFormat.of().formatHex(genesisForkVersion)
          + "]";
    }
  }

  /** Who wraps and releases a bundle's data key. */
  public enum Provider {
    AWS_KMS("aws-kms"),
    DEV("dev");

    private final String id;

    Provider(final String id) {
      this.id = id;
    }

    /** The name in the bundle file. */
    public String id() {
      return id;
    }

    /** Refuses any other name without quoting it, as it can be text from a file put by mistake. */
    static Provider fromId(final String id) {
      return Arrays.stream(values())
          .filter(provider -> provider.id.equals(id))
          .findFirst()
          .orElseThrow(
              () ->
                  new IllegalArgumentException(
                      "Unknown key bundle provider: expected " + AWS_KMS.id + " or " + DEV.id));
    }
  }

  private static final int SHOWN_LENGTH = 64;

  /**
   * {@code value} made safe to put in an error message: escaped to printable ASCII so it can't
   * break a log line, and cut short so a large file can't make a large message.
   */
  public static String shown(final String value) {
    return shown(value, SHOWN_LENGTH);
  }

  /** {@link #shown(String)}, cut after {@code maxLength} code points. */
  public static String shown(final String value, final int maxLength) {
    final StringBuilder shown = new StringBuilder();
    value
        .codePoints()
        .limit(maxLength)
        .forEach(
            c -> {
              if (c >= 0x20 && c < 0x7f) {
                shown.appendCodePoint(c);
              } else {
                shown.append(String.format("\\u%04x", c));
              }
            });
    return value.codePointCount(0, value.length()) > maxLength ? shown + "..." : shown.toString();
  }

  /**
   * The wrapped data key.
   *
   * @param provider who wrapped it
   * @param keyId the KMS key ARN, or {@link #DEV_KEY_ID}
   * @param encryptionContext KMS encryption context; empty for dev
   * @param wrapped the wrapped data key; copied in and out
   */
  @SuppressWarnings("ArrayRecordComponent")
  public record Dek(
      Provider provider, String keyId, Map<String, String> encryptionContext, byte[] wrapped) {
    public static final String DEV_KEY_ID = "dev";

    /** A KMS key ARN, as GenerateDataKey returns it; never an alias. */
    public static final Pattern KMS_KEY_ARN =
        Pattern.compile(
            "arn:(?<partition>[a-z0-9-]+):kms:(?<region>[a-z0-9-]+):(?<account>\\d{12})"
                + ":key/(?<keyId>[A-Za-z0-9-]+)");

    public Dek {
      Objects.requireNonNull(provider, "provider");
      Objects.requireNonNull(keyId, "keyId");
      Objects.requireNonNull(encryptionContext, "encryptionContext");
      Objects.requireNonNull(wrapped, "wrapped");
      // the dev broker binds neither, so anything else would only look meaningful
      if (provider == Provider.DEV && (!keyId.equals(DEV_KEY_ID) || !encryptionContext.isEmpty())) {
        throw new IllegalArgumentException(
            "A dev data key needs keyId dev and an empty encryption context");
      }
      // the value is not quoted: it can be text from a bundle file put there by mistake
      if (provider == Provider.AWS_KMS && !KMS_KEY_ARN.matcher(keyId).matches()) {
        throw new IllegalArgumentException("An aws-kms data key needs a KMS key ARN as keyId");
      }
      if (wrapped.length == 0) {
        throw new IllegalArgumentException("The wrapped data key is empty");
      }
      encryptionContext = Map.copyOf(encryptionContext);
      wrapped = wrapped.clone();
    }

    @Override
    public byte[] wrapped() {
      return wrapped.clone();
    }

    // by content: the record default compares the array by identity
    @Override
    public boolean equals(final Object other) {
      return other instanceof Dek that
          && provider == that.provider
          && keyId.equals(that.keyId)
          && encryptionContext.equals(that.encryptionContext)
          && Arrays.equals(wrapped, that.wrapped);
    }

    @Override
    public int hashCode() {
      return Objects.hash(provider, keyId, encryptionContext, Arrays.hashCode(wrapped));
    }

    @Override
    public String toString() {
      return String.format(
          "Dek[provider=%s, keyId=%s, encryptionContext=%s, wrapped=0x%s]",
          provider.id(), keyId, encryptionContext, HexFormat.of().formatHex(wrapped));
    }
  }
}
