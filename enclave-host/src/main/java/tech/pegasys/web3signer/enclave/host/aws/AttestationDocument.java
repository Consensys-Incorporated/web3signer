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
package tech.pegasys.web3signer.enclave.host.aws;

import tech.pegasys.web3signer.enclave.host.KeyBundle;

import java.io.IOException;
import java.util.Optional;

import com.fasterxml.jackson.core.JsonLocation;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.dataformat.cbor.CBORFactory;
import com.fasterxml.jackson.dataformat.cbor.CBORParser;

/**
 * The {@code nonce} and {@code user_data} of an AWS Nitro attestation document, as AWS specifies it
 * in attestation_process.md of aws-nitro-enclaves-nsm-api: a COSE_Sign1 structure, tagged with 18
 * or not, that is an array of the protected header ({@code bstr}), the unprotected header (a map),
 * the payload ({@code bstr}) and the signature ({@code bstr}). The payload is a map.
 *
 * <p>Jackson's CBOR parser reads the structure in any encoding the specification allows: the Nitro
 * hypervisor, for one, writes the payload map with an indefinite length. Other fields, including
 * any that AWS adds, are skipped unread, tags in them included; on everything read, only the
 * COSE_Sign1 array may carry a tag, 18. The nonce and the user data must be byte strings; null,
 * which the hypervisor writes for an empty field although the specification forbids it, counts as
 * absent, like a missing field. A map with a duplicate key is refused, and items may nest at most
 * {@value #MAX_DEPTH} levels deep.
 *
 * <p>The tag rule follows the specification's CDDL, in which a tagged byte string is not a {@code
 * bstr}. It is conformance, not a defence: inside the signed payload only AWS writes tags, and a
 * tag outside it does not change the bytes read.
 *
 * <p>Two leniencies of the parser remain: it compares map keys by their text, so a byte-string key
 * "nonce" counts as the nonce and the keys 7 and "7" as duplicates, and it reads a definite length
 * of 2^31 bytes or more as an indefinite one. Neither matters for the nonce check: the hypervisor
 * writes no such document, and KMS refuses one that it did not sign.
 *
 * <p>Nothing else is validated, and neither are the signature and the certificate chain: AWS KMS
 * verifies these bytes before it releases a data key to them ("AWS KMS verifies that the
 * attestation document came from a valid source").
 */
final class AttestationDocument {
  // a Nitro document and its payload nest 2 levels each; the limit bounds what the parser tracks
  private static final int MAX_DEPTH = 32;
  private static final int COSE_SIGN1_TAG = 18;
  // the parser's messages can quote the document, a duplicate key for one
  private static final int MAX_REASON_LENGTH = 200;
  // named in errors: the payload is parsed on its own, so its offsets count from its first byte
  private static final String DOCUMENT = "the attestation document";
  private static final String PAYLOAD = "the attestation document's payload";

  private static final CBORFactory CBOR =
      CBORFactory.builder()
          .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
          // undefined is not null: refused where a byte string belongs, not taken as absent
          .enable(CBORParser.Feature.READ_UNDEFINED_AS_EMBEDDED_OBJECT)
          .streamReadConstraints(StreamReadConstraints.builder().maxNestingDepth(MAX_DEPTH).build())
          .build();

  private final byte[] nonce;
  private final byte[] userData;

  private AttestationDocument(final byte[] nonce, final byte[] userData) {
    this.nonce = nonce;
    this.userData = userData;
  }

  /**
   * Reads {@code nonce} and {@code user_data} from a COSE_Sign1 attestation document.
   *
   * @throws IllegalArgumentException when it is not such a document in CBOR; the message names the
   *     part, the byte offset and the field at fault
   */
  static AttestationDocument parse(final byte[] coseSign1) {
    final byte[] payload = read(coseSign1, DOCUMENT, AttestationDocument::payloadOf);
    return read(payload, PAYLOAD, AttestationDocument::fieldsOf);
  }

  /** The nonce the document carries; empty when it carries none or null. */
  Optional<byte[]> nonce() {
    return Optional.ofNullable(nonce).map(byte[]::clone);
  }

  /** The user data the document carries; empty when it carries none or null. */
  Optional<byte[]> userData() {
    return Optional.ofNullable(userData).map(byte[]::clone);
  }

  private static byte[] payloadOf(final CBORParser document) throws IOException {
    if (document.nextToken() != JsonToken.START_ARRAY) {
      throw invalid(document, DOCUMENT, "it is not a COSE_Sign1 array");
    }
    final CBORParser.TagList tags = document.getCurrentTags();
    if (tags.size() > 1) {
      throw invalid(
          document, DOCUMENT, "it has " + tags.size() + " tags, not one tag 18 (COSE_Sign1)");
    }
    if (tags.size() == 1 && tags.getFirstTag() != COSE_SIGN1_TAG) {
      throw invalid(
          document, DOCUMENT, "it has tag " + tags.getFirstTag() + ", not 18 (COSE_Sign1)");
    }
    byteString(document, DOCUMENT, "the protected header", false);
    if (document.nextToken() != JsonToken.START_OBJECT) {
      throw invalid(document, DOCUMENT, "the unprotected header is not a map");
    }
    requireUntagged(document, DOCUMENT, "the unprotected header");
    document.skipChildren();
    final byte[] payload = byteString(document, DOCUMENT, "the payload", false);
    byteString(document, DOCUMENT, "the signature", false);
    if (document.nextToken() != JsonToken.END_ARRAY) {
      throw invalid(document, DOCUMENT, "the COSE_Sign1 array has more than 4 items");
    }
    requireNoTagBeforeEnd(document, DOCUMENT, "the COSE_Sign1 array");
    return payload;
  }

  private static AttestationDocument fieldsOf(final CBORParser payload) throws IOException {
    if (payload.nextToken() != JsonToken.START_OBJECT) {
      throw invalid(payload, PAYLOAD, "it is not a map");
    }
    requireUntagged(payload, PAYLOAD, "it");
    byte[] nonce = null;
    byte[] userData = null;
    // a key that cannot be read belongs to no field yet: only an error in a value names its field
    while (payload.nextToken() == JsonToken.FIELD_NAME) {
      final String field = payload.currentName();
      requireUntagged(payload, PAYLOAD, "the key " + field);
      try {
        switch (field) {
          case "nonce" -> nonce = byteString(payload, PAYLOAD, "nonce", true);
          case "user_data" -> userData = byteString(payload, PAYLOAD, "user_data", true);
          default -> {
            payload.nextToken();
            payload.skipChildren();
            // the parser reads a string lazily: read it now, while its field is known
            payload.finishToken();
          }
        }
      } catch (final JsonProcessingException e) {
        throw invalid(PAYLOAD, e, payload, field);
      }
    }
    requireNoTagBeforeEnd(payload, PAYLOAD, "the map");
    return new AttestationDocument(nonce, userData);
  }

  /**
   * The untagged byte string that {@code what} must be; null for CBOR null when {@code nullable}.
   */
  private static byte[] byteString(
      final CBORParser parser, final String part, final String what, final boolean nullable)
      throws IOException {
    final JsonToken token = parser.nextToken();
    final byte[] bytes;
    if (nullable && token == JsonToken.VALUE_NULL) {
      bytes = null;
    } else if (token == JsonToken.VALUE_EMBEDDED_OBJECT
        && parser.getEmbeddedObject() instanceof byte[] value) {
      bytes = value;
    } else {
      throw invalid(parser, part, what + " is not a byte string");
    }
    requireUntagged(parser, part, what);
    return bytes;
  }

  /** Tags are refused on what is read; within a field that is skipped, they pass unread. */
  private static void requireUntagged(
      final CBORParser parser, final String part, final String what) {
    if (!parser.getCurrentTags().isEmpty()) {
      throw invalid(parser, part, what + " is tagged");
    }
  }

  /** A tag just before the break that ends an indefinite-length map or array tags nothing. */
  private static void requireNoTagBeforeEnd(
      final CBORParser parser, final String part, final String what) {
    if (!parser.getCurrentTags().isEmpty()) {
      throw invalid(parser, part, "a tag before the end of " + what);
    }
  }

  @FunctionalInterface
  private interface Reader<T> {
    T read(CBORParser parser) throws IOException;
  }

  /**
   * Reads the one item in {@code bytes}: CBOR allows a sequence of items, but an attestation
   * document, and its payload, are one each.
   */
  private static <T> T read(final byte[] bytes, final String part, final Reader<T> reader) {
    try (CBORParser parser = CBOR.createParser(bytes)) {
      try {
        final T item = reader.read(parser);
        // by offset: asking for another token would read a lone tag at the end as no token
        final long end = parser.currentLocation().getByteOffset();
        if (end < bytes.length) {
          throw invalid(part, end, null, "trailing bytes");
        }
        return item;
      } catch (final JsonProcessingException e) {
        throw invalid(part, e, parser, null);
      }
    } catch (final IOException e) {
      throw invalid(part, -1, null, String.valueOf(e.getMessage()));
    }
  }

  private static IllegalArgumentException invalid(
      final JsonParser parser, final String part, final String reason) {
    return invalid(part, parser.currentTokenLocation().getByteOffset(), null, reason);
  }

  /** The parser's own refusal; some, such as too deep a nesting, carry no location. */
  private static IllegalArgumentException invalid(
      final String part,
      final JsonProcessingException e,
      final JsonParser parser,
      final String field) {
    final JsonLocation at = e.getLocation() != null ? e.getLocation() : parser.currentLocation();
    return invalid(part, at.getByteOffset(), field, String.valueOf(e.getOriginalMessage()));
  }

  /** Escapes what the document supplied: field names and the parser's quotes of them. */
  private static IllegalArgumentException invalid(
      final String part, final long byteOffset, final String field, final String reason) {
    return new IllegalArgumentException(
        "Cannot read "
            + part
            + (byteOffset < 0 ? "" : " at byte " + byteOffset)
            + (field == null ? "" : ", in field " + KeyBundle.shown(field))
            + ": "
            + KeyBundle.shown(reason, MAX_REASON_LENGTH));
  }
}
