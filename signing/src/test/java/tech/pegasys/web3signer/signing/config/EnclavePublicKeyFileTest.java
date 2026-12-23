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
package tech.pegasys.web3signer.signing.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assumptions.assumeThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class EnclavePublicKeyFileTest {
  @TempDir Path dir;

  @Test
  void aNewOrAnExistingFileInAWritableDirectoryCanBeWritten() throws IOException {
    final Path file = dir.resolve("enclave-public-key.pem");
    assertThatCode(() -> EnclavePublicKeyFile.checkWritable(file)).doesNotThrowAnyException();
    Files.writeString(file, "old");
    assertThatCode(() -> EnclavePublicKeyFile.checkWritable(file)).doesNotThrowAnyException();
    // the check writes nothing
    try (Stream<Path> entries = Files.list(dir)) {
      assertThat(entries).containsExactly(file);
    }
  }

  @Test
  void aDirectoryIsRefused() {
    assertThatThrownBy(() -> EnclavePublicKeyFile.checkWritable(dir))
        .isInstanceOf(IOException.class)
        .hasMessage("Cannot write " + dir + ": it is a directory");
  }

  @Test
  void aFileInADirectoryThatDoesNotExistIsRefused() {
    final Path file = dir.resolve("missing").resolve("enclave-public-key.pem");
    assertThatThrownBy(() -> EnclavePublicKeyFile.checkWritable(file))
        .isInstanceOf(IOException.class)
        .hasMessage("Cannot write " + file + ": no such directory " + dir.resolve("missing"));
  }

  @Test
  void aFileInADirectoryThatCannotBeWrittenIsRefused() throws IOException {
    final Path readOnly = Files.createDirectory(dir.resolve("read-only"));
    Files.setPosixFilePermissions(readOnly, PosixFilePermissions.fromString("r-xr-xr-x"));
    // root writes anyway
    assumeThat(Files.isWritable(readOnly)).isFalse();
    final Path file = readOnly.resolve("enclave-public-key.pem");
    assertThatThrownBy(() -> EnclavePublicKeyFile.checkWritable(file))
        .isInstanceOf(IOException.class)
        .hasMessage("Cannot write " + file + ": permission denied for directory " + readOnly);
  }
}
