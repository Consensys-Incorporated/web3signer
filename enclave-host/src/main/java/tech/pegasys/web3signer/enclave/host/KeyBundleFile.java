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

import tech.pegasys.web3signer.enclave.protocol.KeySettings;
import tech.pegasys.web3signer.enclave.protocol.Messages.SealedKey;

import java.io.Closeable;
import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.charset.CharacterCodingException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.annotation.JsonSetter;
import com.fasterxml.jackson.annotation.Nulls;
import com.fasterxml.jackson.core.JsonLocation;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.json.JsonWriteFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonMappingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.cfg.CoercionAction;
import com.fasterxml.jackson.databind.cfg.CoercionInputShape;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.databind.type.LogicalType;

/** The key bundle file: its JSON format, and reading and writing it on disk. */
public final class KeyBundleFile {
  /** Bundle file format version. */
  public static final int VERSION = 2;

  // strict about structure: no duplicate, missing or null fields or entries, no type
  // coercion, nothing after it
  private static final ObjectMapper MAPPER =
      JsonMapper.builder()
          .defaultSetterInfo(JsonSetter.Value.construct(Nulls.FAIL, Nulls.FAIL))
          .enable(DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY)
          .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
          .disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
          .enable(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS)
          .enable(SerializationFeature.INDENT_OUTPUT)
          // ASCII out, so a string that isn't valid UTF-16 still writes and reads back
          .enable(JsonWriteFeature.ESCAPE_NON_ASCII)
          .withCoercionConfig(
              LogicalType.Textual,
              c -> {
                c.setCoercion(CoercionInputShape.Integer, CoercionAction.Fail);
                c.setCoercion(CoercionInputShape.Float, CoercionAction.Fail);
                c.setCoercion(CoercionInputShape.Boolean, CoercionAction.Fail);
              })
          .withCoercionConfig(
              LogicalType.Boolean,
              c -> {
                c.setCoercion(CoercionInputShape.Integer, CoercionAction.Fail);
                c.setCoercion(CoercionInputShape.String, CoercionAction.Fail);
              })
          .build();

  private record FileJson(
      @JsonProperty(required = true) int version,
      @JsonProperty(required = true) DekJson dek,
      @JsonProperty(required = true) NetworkJson network,
      @JsonProperty(required = true) List<KeyJson> keys) {}

  private record NetworkJson(
      @JsonProperty(value = "genesis_validators_root", required = true)
          String genesisValidatorsRoot,
      @JsonProperty(value = "genesis_fork_version", required = true) String genesisForkVersion) {
    static NetworkJson of(final KeyBundle.Network network) {
      return new NetworkJson(
          hex(network.genesisValidatorsRoot()), hex(network.genesisForkVersion()));
    }

    KeyBundle.Network toNetwork() {
      final byte[] root = unhex("network.genesis_validators_root", genesisValidatorsRoot);
      final byte[] forkVersion = unhex("network.genesis_fork_version", genesisForkVersion);
      try {
        return new KeyBundle.Network(root, forkVersion);
      } catch (final IllegalArgumentException e) {
        throw invalidAt("network", e);
      }
    }
  }

  private record DekJson(
      @JsonProperty(required = true) String provider,
      @JsonProperty(required = true) String keyId,
      @JsonProperty(required = true) Map<String, String> encryptionContext,
      @JsonProperty(required = true) String wrapped) {
    static DekJson of(final KeyBundle.Dek dek) {
      return new DekJson(
          dek.provider().id(), dek.keyId(), dek.encryptionContext(), hex(dek.wrapped()));
    }

    /** {@link KeyBundle.Dek} checks the values. */
    KeyBundle.Dek toDek() {
      return new KeyBundle.Dek(
          KeyBundle.Provider.fromId(provider),
          keyId,
          encryptionContext,
          unhex("dek.wrapped", wrapped));
    }
  }

  private record KeyJson(
      @JsonProperty(required = true) String pubkey,
      @JsonProperty(required = true) String nonce,
      @JsonProperty(required = true) String ciphertext,
      @JsonProperty(value = "allow_voluntary_exits", required = true) boolean allowVoluntaryExits,
      @JsonProperty(value = "allow_deposits", required = true) boolean allowDeposits) {
    static KeyJson of(final SealedKey key) {
      final KeySettings settings = key.settings();
      return new KeyJson(
          hex(key.pubKey()),
          hex(key.nonce()),
          hex(key.ciphertext()),
          settings.allowsVoluntaryExits(),
          settings.allowsDeposits());
    }

    /** {@link SealedKey} checks the sizes. */
    SealedKey toSealedKey(final String path, final KeyBundle.Network network) {
      final byte[] pubKey = unhex(path + ".pubkey", pubkey);
      final byte[] nonceBytes = unhex(path + ".nonce", nonce);
      final byte[] ciphertextBytes = unhex(path + ".ciphertext", ciphertext);
      try {
        final KeySettings settings =
            KeySettings.of(
                network.genesisValidatorsRoot(),
                network.genesisForkVersion(),
                allowVoluntaryExits,
                allowDeposits);
        return new SealedKey(pubKey, nonceBytes, ciphertextBytes, settings);
      } catch (final IllegalArgumentException e) {
        throw invalidAt(path, e);
      }
    }
  }

  private KeyBundleFile() {}

  public static String toJson(final KeyBundle bundle) {
    try {
      return MAPPER.writeValueAsString(
          new FileJson(
              VERSION,
              DekJson.of(bundle.dek()),
              NetworkJson.of(bundle.network()),
              bundle.keys().stream().map(KeyJson::of).toList()));
    } catch (final IOException e) {
      throw new IllegalStateException("Cannot serialise key bundle", e);
    }
  }

  /**
   * Reads a bundle written by {@link #toJson}. Refuses malformed or ambiguous input; unknown fields
   * are ignored.
   */
  public static KeyBundle fromJson(final String json) {
    final FileJson file;
    try {
      // read as a tree, so the version is checked first and duplicate fields are refused
      final JsonNode tree = MAPPER.readTree(json);
      if (!tree.isObject()) {
        throw new IllegalArgumentException("Key bundle is not a JSON object");
      }
      final JsonNode version = tree.path("version");
      if (!version.isInt() || version.intValue() != VERSION) {
        // only a number is shown: any other value could be text from a file put here by mistake
        throw new IllegalArgumentException(
            "Unsupported key bundle version: "
                + (version.isMissingNode()
                    ? "none"
                    : version.isInt() ? version.intValue() : "not an integer")
                + (version.isInt() && version.intValue() < VERSION
                    ? ". Seal the keys again with this version of web3signer."
                    : ""));
      }
      file = MAPPER.treeToValue(tree, FileJson.class);
    } catch (final JsonProcessingException e) {
      throw invalid(e);
    }
    final KeyBundle.Network network = file.network().toNetwork();
    return new KeyBundle(
        file.dek().toDek(),
        network,
        IntStream.range(0, file.keys().size())
            .mapToObj(i -> file.keys().get(i).toSealedKey("keys." + i, network))
            .toList());
  }

  /**
   * Says where and what kind of error, never Jackson's message nor the exception as cause: both
   * quote the text that could not be read, which can be a secret when a key or password file is
   * installed as the bundle by mistake.
   */
  private static IllegalArgumentException invalid(final JsonProcessingException e) {
    final String what;
    if (!(e instanceof JsonMappingException mapping)) {
      what = "not well-formed JSON";
    } else if (!mapping.getPath().isEmpty()) {
      what = "missing, null or of the wrong type";
    } else {
      what = "a field given twice, or content after the bundle";
    }
    return new IllegalArgumentException("Key bundle is not valid" + where(e) + ": " + what);
  }

  /** The bundle's own field names; any other name, such as an encryption context key, is data. */
  private static final Set<String> FIELD_NAMES =
      Set.of(
          "version",
          "dek",
          "network",
          "keys",
          "provider",
          "keyId",
          "encryptionContext",
          "wrapped",
          "genesis_validators_root",
          "genesis_fork_version",
          "nonce",
          "pubkey",
          "ciphertext",
          "allow_voluntary_exits",
          "allow_deposits");

  /**
   * Where the error is: the field path if there is one, since a tree has no line numbers, otherwise
   * the line and column. A name that is not one of the bundle's fields shows as {@code ?}.
   */
  private static String where(final JsonProcessingException e) {
    if (e instanceof JsonMappingException mapping && !mapping.getPath().isEmpty()) {
      return mapping.getPath().stream()
          .map(
              r ->
                  r.getFieldName() == null
                      ? String.valueOf(r.getIndex())
                      : FIELD_NAMES.contains(r.getFieldName()) ? r.getFieldName() : "?")
          .collect(Collectors.joining(".", " at `", "`"));
    }
    final JsonLocation location = e.getLocation();
    return location != null && location.getLineNr() > 0
        ? " at line " + location.getLineNr() + ", column " + location.getColumnNr()
        : "";
  }

  private static String hex(final byte[] bytes) {
    return "0x" + HexFormat.of().formatHex(bytes);
  }

  /**
   * ASCII hex digits only: tuweni's parser also takes other Unicode digits. The parser's message
   * quotes the value, so it is dropped.
   */
  private static byte[] unhex(final String path, final String value) {
    try {
      return HexFormat.of().parseHex(value.startsWith("0x") ? value.substring(2) : value);
    } catch (final IllegalArgumentException e) {
      throw invalidAt(
          path,
          new IllegalArgumentException(
              "not hex: expected pairs of 0-9, a-f or A-F after an optional 0x"));
    }
  }

  private static IllegalArgumentException invalidAt(
      final String path, final IllegalArgumentException e) {
    return new IllegalArgumentException(
        "Key bundle is not valid at `" + path + "`: " + e.getMessage(), e);
  }

  /** As {@link #fromJson}, with the file named in any error about its content. */
  public static KeyBundle read(final Path file) throws IOException {
    try {
      return fromJson(Files.readString(file));
    } catch (final CharacterCodingException e) {
      throw new IllegalArgumentException(file + ": Key bundle is not valid UTF-8", e);
    } catch (final IllegalArgumentException e) {
      throw new IllegalArgumentException(file + ": " + e.getMessage(), e);
    }
  }

  /**
   * Writes a new bundle file, replacing any existing one. Like any new file it gets the default
   * permissions and the current user as owner, and a symlink at {@code file} is replaced rather
   * than followed.
   *
   * @throws IOException if the bundle can't be written, or if it was written but syncing its folder
   *     failed, so it may not survive a crash
   */
  public static void write(final KeyBundle bundle, final Path file) throws IOException {
    // synced beside it then renamed over it, so a crash leaves the old bundle or the new one
    final Path temp = file.resolveSibling(file.getFileName() + ".tmp-" + UUID.randomUUID());
    // as a resource, so a failed delete is added to a write error rather than hiding it
    try (Closeable _ = () -> Files.deleteIfExists(temp)) {
      Files.writeString(
          temp, toJson(bundle), StandardOpenOption.CREATE_NEW, StandardOpenOption.SYNC);
      Files.move(temp, file, StandardCopyOption.ATOMIC_MOVE);
    }
    // so the rename survives a power loss; Windows can't open a folder to sync it
    if (!System.getProperty("os.name", "").startsWith("Windows")) {
      try (FileChannel folder =
          FileChannel.open(file.toAbsolutePath().getParent(), StandardOpenOption.READ)) {
        folder.force(true);
      }
    }
  }
}
