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

import java.io.IOException;
import java.util.Optional;

import com.fasterxml.jackson.core.JsonLocation;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.JsonStreamContext;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.dataformat.cbor.CBORFactory;
import com.fasterxml.jackson.dataformat.cbor.CBORParser;

/**
 * The {@code nonce} of an AWS Nitro attestation document, as AWS specifies it in
 * attestation_process.md of aws-nitro-enclaves-nsm-api: a COSE_Sign1 structure, tagged with 18 or
 * not, that is an array of the protected header ({@code bstr}), the unprotected header (a map), the
 * payload ({@code bstr}) and the signature ({@code bstr}). The payload is a map.
 *
 * <p>Jackson's CBOR parser reads the structure in any encoding the specification allows: the Nitro
 * hypervisor, for one, writes the payload map with an indefinite length. Other fields, including
 * any that AWS adds, are skipped unread. The nonce must be a byte string; null, which the
 * hypervisor writes for an empty field although the specification forbids it, counts as absent,
 * like a missing field. A map with a duplicate key is refused, and items may nest at most {@value
 * #MAX_DEPTH} levels deep.
 *
 * <p>Nothing else is validated, and neither are the signature and the certificate chain: AWS KMS
 * verifies these bytes before it releases a data key to them ("AWS KMS verifies that the
 * attestation document came from a valid source").
 */
final class AttestationDocument {
  // the specification needs 3 levels; the limit only bounds what the parser keeps track of
  private static final int MAX_DEPTH = 32;
  private static final int COSE_SIGN1_TAG = 18;
  private static final int NO_TAG = -1;
  // named in errors: the payload is parsed on its own, so its offsets count from its first byte
  private static final String DOCUMENT = "the attestation document";
  private static final String PAYLOAD = "the attestation document's payload";

  private static final CBORFactory CBOR =
      CBORFactory.builder()
          .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
          .streamReadConstraints(StreamReadConstraints.builder().maxNestingDepth(MAX_DEPTH).build())
          .build();

  private final byte[] nonce;

  private AttestationDocument(final byte[] nonce) {
    this.nonce = nonce;
  }

  /**
   * Reads {@code nonce} from a COSE_Sign1 attestation document.
   *
   * @throws IllegalArgumentException when it is not such a document in CBOR; the message names the
   *     part, the byte offset and the field at fault
   */
  static AttestationDocument parse(final byte[] coseSign1) {
    final byte[] payload = read(coseSign1, DOCUMENT, AttestationDocument::payloadOf);
    return new AttestationDocument(read(payload, PAYLOAD, AttestationDocument::nonceOf));
  }

  /** The nonce the document carries; empty when it carries none or null. */
  Optional<byte[]> nonce() {
    return Optional.ofNullable(nonce).map(byte[]::clone);
  }

  private static byte[] payloadOf(final CBORParser document) throws IOException {
    if (document.nextToken() != JsonToken.START_ARRAY) {
      throw invalid(document, DOCUMENT, "it is not a COSE_Sign1 array");
    }
    final int tag = document.getCurrentTag();
    if (tag != NO_TAG && tag != COSE_SIGN1_TAG) {
      throw invalid(document, DOCUMENT, "it has tag " + tag + ", not 18 (COSE_Sign1)");
    }
    byteString(document, DOCUMENT, "the protected header");
    if (document.nextToken() != JsonToken.START_OBJECT) {
      throw invalid(document, DOCUMENT, "the unprotected header is not a map");
    }
    document.skipChildren();
    final byte[] payload = byteString(document, DOCUMENT, "the payload");
    byteString(document, DOCUMENT, "the signature");
    if (document.nextToken() != JsonToken.END_ARRAY) {
      throw invalid(document, DOCUMENT, "the COSE_Sign1 array has more than 4 items");
    }
    return payload;
  }

  /** The nonce, or null when the payload carries none. */
  private static byte[] nonceOf(final CBORParser payload) throws IOException {
    if (payload.nextToken() != JsonToken.START_OBJECT) {
      throw invalid(payload, PAYLOAD, "it is not a map");
    }
    byte[] nonce = null;
    while (payload.nextToken() == JsonToken.FIELD_NAME) {
      if (payload.currentName().equals("nonce")) {
        nonce = byteStringOrNull(payload, "nonce");
      } else {
        payload.nextToken();
        payload.skipChildren();
      }
    }
    return nonce;
  }

  private static byte[] byteString(final JsonParser parser, final String part, final String what)
      throws IOException {
    if (parser.nextToken() != JsonToken.VALUE_EMBEDDED_OBJECT) {
      throw invalid(parser, part, what + " is not a byte string");
    }
    return parser.getBinaryValue();
  }

  private static byte[] byteStringOrNull(final JsonParser payload, final String field)
      throws IOException {
    final JsonToken token = payload.nextToken();
    if (token == JsonToken.VALUE_NULL) {
      return null;
    }
    if (token != JsonToken.VALUE_EMBEDDED_OBJECT) {
      throw invalid(payload, PAYLOAD, field + " is not a byte string");
    }
    return payload.getBinaryValue();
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
        if (parser.nextToken() != null) {
          throw invalid(parser, part, "trailing bytes");
        }
        return item;
      } catch (final JsonProcessingException e) {
        // the parser's own refusals; some, such as too deep a nesting, carry no location
        final JsonLocation at =
            e.getLocation() != null ? e.getLocation() : parser.currentLocation();
        throw invalid(part, at.getByteOffset(), fieldOf(parser), e.getOriginalMessage());
      }
    } catch (final IOException e) {
      throw invalid(part, -1, null, e.getMessage());
    }
  }

  /** The innermost field the parser is in, or null outside any. */
  private static String fieldOf(final JsonParser parser) {
    for (JsonStreamContext context = parser.getParsingContext();
        context != null;
        context = context.getParent()) {
      if (context.getCurrentName() != null) {
        return context.getCurrentName();
      }
    }
    return null;
  }

  private static IllegalArgumentException invalid(
      final JsonParser parser, final String part, final String reason) {
    return invalid(part, parser.currentTokenLocation().getByteOffset(), null, reason);
  }

  private static IllegalArgumentException invalid(
      final String part, final long byteOffset, final String field, final String reason) {
    return new IllegalArgumentException(
        "Cannot read "
            + part
            + (byteOffset < 0 ? "" : " at byte " + byteOffset)
            + (field == null ? "" : ", in field " + field)
            + ": "
            + reason);
  }
}
