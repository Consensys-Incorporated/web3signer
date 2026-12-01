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
package tech.pegasys.web3signer.enclave.signer.aws;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.HexFormat;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class NsmCborTest {
  private static final HexFormat HEX = HexFormat.of();

  @Test
  void encodesTheAwsTestRequest() {
    assertThat(
            HEX.formatHex(
                NsmCbor.encodeAttestationRequest(HEX.parseHex("0909"), null, HEX.parseHex("07"))))
        .isEqualTo(
            "a16b4174746573746174696f6ea369757365725f64617461420909656e6f6e6365f66a7075626c69635f6b65794107");
  }

  /** The head of a byte string changes form at 24, 256 and 65,536 bytes. */
  @ParameterizedTest
  @CsvSource({
    "0,40",
    "23,57",
    "24,5818",
    "255,58ff",
    "256,590100",
    "65535,59ffff",
    "65536,5a00010000"
  })
  void aByteStringHasTheShortestHeadForItsLength(final int length, final String head) {
    // the nonce is the one value of the request that the host chooses
    final byte[] request = NsmCbor.encodeAttestationRequest(null, new byte[length], new byte[1]);

    assertThat(HEX.formatHex(request))
        .contains("656e6f6e6365" + head + "00".repeat(length) + "6a7075626c69635f6b6579");
  }

  @ParameterizedTest
  @CsvSource({
    "0,40",
    "23,57",
    "24,5818",
    "255,58ff",
    "256,590100",
    "65535,59ffff",
    "65536,5a00010000"
  })
  void aDocumentIsReadWhateverTheFormOfItsHead(final int length, final String head)
      throws Exception {
    final byte[] response =
        HEX.parseHex("a16b4174746573746174696f6ea168646f63756d656e74" + head + "07".repeat(length));
    final byte[] document = new byte[length];
    java.util.Arrays.fill(document, (byte) 7);

    assertThat(NsmCbor.decodeAttestationResponse(response)).isEqualTo(document);
  }

  @Test
  void aDocumentShorterThanItsHeadSaysIsTruncated() {
    // 24 bytes announced in the one-byte form, 23 present
    final byte[] response =
        HEX.parseHex("a16b4174746573746174696f6ea168646f63756d656e74" + "5818" + "07".repeat(23));

    assertThatThrownBy(() -> NsmCbor.decodeAttestationResponse(response))
        .isInstanceOf(NsmCbor.NsmException.class)
        .hasMessage("truncated NSM response");
  }

  @Test
  void encodesTheRequestThisSignerSends() {
    assertThat(
            HEX.formatHex(
                NsmCbor.encodeAttestationRequest(null, HEX.parseHex("0102"), HEX.parseHex("07"))))
        .isEqualTo(
            "a16b4174746573746174696f6ea369757365725f64617461f6656e6f6e63654201026a7075626c69635f6b65794107");
  }

  @Test
  void encodesLongByteStrings() {
    final byte[] request = NsmCbor.encodeAttestationRequest(null, new byte[32], new byte[294]);
    // a 294-byte SPKI takes the two-byte length form: 0x59 0x01 0x26
    assertThat(HEX.formatHex(request)).contains("5820" + "00".repeat(32)).contains("590126");
  }

  @Test
  void decodesTheDocument() throws Exception {
    assertThat(
            NsmCbor.decodeAttestationResponse(
                HEX.parseHex("a16b4174746573746174696f6ea168646f63756d656e7442d284")))
        .isEqualTo(HEX.parseHex("d284"));
    final byte[] large = new byte[4790];
    final byte[] response =
        HEX.parseHex(
            "a16b4174746573746174696f6ea168646f63756d656e74" + "5912b6" + "00".repeat(4790));
    assertThat(NsmCbor.decodeAttestationResponse(response)).isEqualTo(large);
    // the four-byte length form: 0x5a 0x00000002
    assertThat(
            NsmCbor.decodeAttestationResponse(
                HEX.parseHex("a16b4174746573746174696f6ea168646f63756d656e745a00000002d284")))
        .isEqualTo(HEX.parseHex("d284"));
  }

  @Test
  void reportsTheErrorName() {
    assertThatThrownBy(
            () ->
                NsmCbor.decodeAttestationResponse(
                    HEX.parseHex("a1654572726f726c496e76616c6964496e646578")))
        .isInstanceOf(NsmCbor.NsmException.class)
        .hasMessage("NSM error InvalidIndex");
  }

  @ParameterizedTest
  @CsvSource({
    "'', truncated NSM response",
    // outer map with no entry
    "a0, unexpected NSM response",
    // document shorter than its length
    "a16b4174746573746174696f6ea168646f63756d656e7442d2, truncated NSM response",
    // a byte after the document
    "a16b4174746573746174696f6ea168646f63756d656e7442d28400, unexpected NSM response",
    // eight-byte length form
    "a16b4174746573746174696f6ea168646f63756d656e745bffffffffffffffff, unsupported CBOR length in NSM response",
    // four-byte length form, 0xffffffff
    "a16b4174746573746174696f6ea168646f63756d656e745affffffff, truncated NSM response",
    // kind "attestation", not "Attestation"
    "a16b6174746573746174696f6ea168646f63756d656e7442d284, unexpected NSM response",
    // inner key "public_key", not "document"
    "a16b4174746573746174696f6ea16a7075626c69635f6b657942d284, unexpected NSM response",
    // document is null
    "a16b4174746573746174696f6ea168646f63756d656e74f6, unexpected NSM response",
    // inner map with a second entry, "public_key": null
    "a16b4174746573746174696f6ea268646f63756d656e7442d2846a7075626c69635f6b6579f6, unexpected NSM response"
  })
  void refusesMalformedResponses(final String hex, final String message) {
    assertThatThrownBy(() -> NsmCbor.decodeAttestationResponse(HEX.parseHex(hex)))
        .isExactlyInstanceOf(NsmCbor.NsmException.class)
        .hasMessage(message);
  }
}
