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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static tech.pegasys.web3signer.enclave.host.aws.TestAttestationDocuments.array;
import static tech.pegasys.web3signer.enclave.host.aws.TestAttestationDocuments.bstr;
import static tech.pegasys.web3signer.enclave.host.aws.TestAttestationDocuments.concat;
import static tech.pegasys.web3signer.enclave.host.aws.TestAttestationDocuments.coseSign1;
import static tech.pegasys.web3signer.enclave.host.aws.TestAttestationDocuments.document;
import static tech.pegasys.web3signer.enclave.host.aws.TestAttestationDocuments.filled;
import static tech.pegasys.web3signer.enclave.host.aws.TestAttestationDocuments.head;
import static tech.pegasys.web3signer.enclave.host.aws.TestAttestationDocuments.indefiniteMap;
import static tech.pegasys.web3signer.enclave.host.aws.TestAttestationDocuments.map;
import static tech.pegasys.web3signer.enclave.host.aws.TestAttestationDocuments.payload;
import static tech.pegasys.web3signer.enclave.host.aws.TestAttestationDocuments.tstr;
import static tech.pegasys.web3signer.enclave.host.aws.TestAttestationDocuments.uint;

import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import java.util.HexFormat;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class AttestationDocumentTest {
  private static final byte[] NONCE = filled(32, 0x5a);
  private static final byte[] USER_DATA = filled(91, 0x6b);
  private static final byte[] PROTECTED_HEADER = {(byte) 0xa1, 0x01, 0x38, 0x22};

  private static void assertRefused(final byte[] document, final String messagePart) {
    assertThatThrownBy(() -> AttestationDocument.parse(document))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageStartingWith("Cannot read the attestation document")
        .hasMessageContaining(messagePart);
  }

  private static byte[] nonceOf(final byte[] document) {
    return AttestationDocument.parse(document).nonce().orElseThrow();
  }

  private static byte[] resource(final String name) throws IOException {
    try (InputStream in = AttestationDocumentTest.class.getResourceAsStream(name)) {
      return in.readAllBytes();
    }
  }

  @ParameterizedTest
  @ValueSource(booleans = {true, false})
  void readsTheNonceOfATaggedOrUntaggedDocument(final boolean tagged) {
    assertThat(nonceOf(coseSign1(payload(NONCE, USER_DATA), tagged))).isEqualTo(NONCE);
  }

  @Test
  void aNullOrMissingNonceIsEmpty() {
    assertThat(AttestationDocument.parse(document(null, USER_DATA)).nonce()).isEmpty();
    final byte[] payload = map(tstr("module_id"), tstr("i-0"), tstr("pcrs"), map());
    assertThat(AttestationDocument.parse(coseSign1(payload, true)).nonce()).isEmpty();
  }

  @Test
  void readsADefiniteLengthPayload() {
    final byte[] payload = map(tstr("user_data"), bstr(USER_DATA), tstr("nonce"), bstr(NONCE));
    assertThat(nonceOf(coseSign1(payload, false))).isEqualTo(NONCE);
  }

  @Test
  void readsADocumentFromAnEnclaveWithATlsKeyInUserData() throws IOException {
    // GET_EVIDENCE from an enclave in production mode on a Nitro instance, asked with this nonce;
    // the enclave build put its TLS key into user_data
    assertThat(nonceOf(resource("nitro-attestation-document.cbor")))
        .isEqualTo(
            HexFormat.of()
                .parseHex("a1f76ff47c16ffb6d923ea7f65012b8b598a784dc011a9c317e63d83fd436d61"));
  }

  @Test
  void readsADocumentFromTheCurrentEnclaveImage() throws IOException {
    // GET_EVIDENCE from the enclave image of 26.12.0+5-g13e7f3e0 in production mode on a Nitro
    // instance, asked with this nonce: untagged, user_data null, as production sends it today
    assertThat(nonceOf(resource("nitro-attestation-document-current-image.cbor")))
        .isEqualTo(
            HexFormat.of()
                .parseHex("7c1d3b2e5a0f4968b1e2d3c4a5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718"));
  }

  @Test
  void readsIndefiniteLengthsAnywhere() {
    final byte[] startArray = {(byte) 0x9f};
    final byte[] startBytes = {0x5f};
    final byte[] end = {(byte) 0xff};
    final byte[] payload =
        indefiniteMap(
            tstr("cabundle"),
            concat(startArray, bstr(filled(3, 1)), bstr(filled(4, 2)), end),
            tstr("pcrs"),
            indefiniteMap(uint(0), bstr(filled(48, 0))),
            // the nonce in two chunks
            tstr("nonce"),
            concat(startBytes, bstr(Arrays.copyOf(NONCE, 10)), bstr(tail(NONCE, 10)), end));
    // the COSE_Sign1 array, and the payload in chunks
    final byte[] document =
        concat(
            startArray,
            bstr(PROTECTED_HEADER),
            map(),
            concat(startBytes, bstr(Arrays.copyOf(payload, 50)), bstr(tail(payload, 50)), end),
            bstr(filled(96, 0x44)),
            end);
    assertThat(nonceOf(document)).isEqualTo(NONCE);
  }

  private static byte[] tail(final byte[] bytes, final int from) {
    return Arrays.copyOfRange(bytes, from, bytes.length);
  }

  @Test
  void skipsOtherFieldsWhateverTheirType() {
    final byte[] payload =
        map(
            tstr("negative"),
            head(1, 34),
            tstr("half_float"),
            new byte[] {(byte) 0xf9, 0x3c, 0x00},
            tstr("double"),
            concat(new byte[] {(byte) 0xfb}, filled(8, 0x40)),
            tstr("true"),
            new byte[] {(byte) 0xf5},
            tstr("tagged"),
            concat(new byte[] {(byte) 0xc1}, uint(1_764_000_000L)),
            // a key that is not text
            uint(7),
            bstr(filled(2, 7)),
            // a field AWS might add
            tstr("future_field"),
            map(tstr("anything"), array(uint(1), tstr("x"))),
            tstr("nonce"),
            bstr(NONCE));
    assertThat(nonceOf(coseSign1(payload, true))).isEqualTo(NONCE);
  }

  @Test
  void aLongChainOfTagsDoesNotOverflowTheStack() {
    // 100,000 tags in front of one value: read, or refused, but no StackOverflowError
    final byte[] tags = filled(100_000, 0xc1);
    final byte[] payload = map(tstr("x"), concat(tags, uint(1)), tstr("nonce"), bstr(NONCE));
    // the parser keeps tags in a list, not on the stack: the chain is read
    assertThat(nonceOf(coseSign1(payload, true))).isEqualTo(NONCE);
  }

  @Test
  void nestingDeeperThan32IsRefused() {
    assertThat(AttestationDocument.parse(coseSign1(map(tstr("x"), nestedArrays(31)), true)).nonce())
        .isEmpty();
    // the parser's refusal carries no location; the offset is where the parser stopped
    assertThatThrownBy(
            () -> AttestationDocument.parse(coseSign1(map(tstr("x"), nestedArrays(32)), true)))
        .hasMessageMatching(
            "Cannot read the attestation document's payload at byte \\d+, in field x:"
                + " Document nesting depth \\(33\\) exceeds the maximum allowed \\(32.*");
  }

  private static byte[] nestedArrays(final int count) {
    byte[] nested = array();
    for (int i = 1; i < count; i++) {
      nested = array(nested);
    }
    return nested;
  }

  @Test
  void aTruncatedDocumentIsRefused() {
    final byte[] document = document(NONCE, USER_DATA);
    for (final int length : new int[] {0, 1, 10, document.length / 2, document.length - 1}) {
      assertRefused(Arrays.copyOf(document, length), "");
    }
    // a payload map, and the COSE_Sign1 array, without their final break
    assertRefused(
        coseSign1(concat(new byte[] {(byte) 0xbf}, tstr("nonce"), bstr(NONCE)), true), "payload");
    assertRefused(
        concat(
            new byte[] {(byte) 0x9f},
            bstr(PROTECTED_HEADER),
            map(),
            bstr(payload(NONCE, null)),
            bstr(new byte[96])),
        "");
    // a byte string of 2^64 - 1 bytes
    assertRefused(
        coseSign1(map(tstr("x"), concat(new byte[] {0x5b}, filled(8, 0xff))), true), "payload");
  }

  @Test
  void trailingBytesAreRefused() {
    final byte[] document = document(NONCE, USER_DATA);
    assertRefused(Arrays.copyOf(document, document.length + 1), "trailing bytes");
    final byte[] payload = concat(payload(NONCE, USER_DATA), new byte[] {0});
    assertRefused(coseSign1(payload, true), "payload at byte");
  }

  @Test
  void aDuplicateKeyIsRefused() {
    final byte[] payload =
        map(
            tstr("nonce"),
            bstr(NONCE),
            tstr("user_data"),
            bstr(USER_DATA),
            tstr("nonce"),
            bstr(NONCE));
    assertRefused(coseSign1(payload, true), "nonce");
  }

  @Test
  void otherStructuresAreRefused() {
    final byte[] payload = bstr(payload(NONCE, null));
    final byte[] signature = bstr(new byte[96]);
    assertRefused(map(), "it is not a COSE_Sign1 array");
    assertRefused(
        concat(new byte[] {(byte) 0xd8, 0x40}, coseSign1(payload(NONCE, USER_DATA), false)),
        "it has tag 64, not 18 (COSE_Sign1)");
    assertRefused(array(map(), map(), payload, signature), "the protected header is not");
    assertRefused(
        array(bstr(PROTECTED_HEADER), array(), payload, signature),
        "the unprotected header is not a map");
    assertRefused(
        array(bstr(PROTECTED_HEADER), map(), map(), signature), "the payload is not a byte string");
    assertRefused(
        array(bstr(PROTECTED_HEADER), map(), payload, tstr("sig")),
        "the signature is not a byte string");
    assertRefused(
        array(bstr(PROTECTED_HEADER), map(), payload), "the signature is not a byte string");
    assertRefused(
        array(bstr(PROTECTED_HEADER), map(), payload, signature, map()),
        "the COSE_Sign1 array has more than 4 items");
    assertRefused(coseSign1(array(), true), "payload at byte 0: it is not a map");
    assertRefused(coseSign1(map(tstr("nonce"), uint(1)), true), "nonce is not a byte string");
  }

  @Test
  void aRefusalNamesThePartTheByteAndTheField() {
    // payload: a1 65 "nonce" 63 "abc", so the value of nonce starts at byte 7 of the payload
    assertThatThrownBy(
            () -> AttestationDocument.parse(coseSign1(map(tstr("nonce"), tstr("abc")), true)))
        .hasMessage(
            "Cannot read the attestation document's payload at byte 7: nonce is not a byte string");
    // the parser's own refusal inside a field: a byte string of 2^64 - 1 bytes
    final byte[] tooLong = concat(new byte[] {0x5b}, filled(8, 0xff));
    assertThatThrownBy(() -> AttestationDocument.parse(coseSign1(map(tstr("x"), tooLong), true)))
        .hasMessageMatching(
            "Cannot read the attestation document's payload at byte \\d+, in field x: .+");
  }

  @Test
  void returnsCopies() {
    final AttestationDocument parsed = AttestationDocument.parse(document(NONCE, USER_DATA));
    parsed.nonce().orElseThrow()[0] = 0;
    assertThat(parsed.nonce()).hasValueSatisfying(n -> assertThat(n).isEqualTo(NONCE));
  }
}
