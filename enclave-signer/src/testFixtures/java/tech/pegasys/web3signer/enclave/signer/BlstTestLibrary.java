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
package tech.pegasys.web3signer.enclave.signer;

import tech.pegasys.web3signer.enclave.signer.keys.Blst;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Locale;

/** The blst native library from the jblst jar on the test classpath, copied to a temp file. */
public final class BlstTestLibrary {
  private static Path path;
  private static Blst blst;

  private BlstTestLibrary() {}

  public static synchronized Path path() {
    if (path == null) {
      final String resource = "/supranational/blst/" + platformDirectory() + "/" + libraryName();
      try (InputStream in = BlstTestLibrary.class.getResourceAsStream(resource)) {
        if (in == null) {
          throw new IllegalStateException("jblst library not on the classpath: " + resource);
        }
        final Path file = Files.createTempFile("blst", libraryName());
        file.toFile().deleteOnExit();
        Files.copy(in, file, StandardCopyOption.REPLACE_EXISTING);
        path = file;
      } catch (final IOException e) {
        throw new UncheckedIOException(e);
      }
    }
    return path;
  }

  /** One {@link Blst} for all tests: each new one binds the native functions again. */
  public static synchronized Blst blst() {
    if (blst == null) {
      blst = new Blst(path());
    }
    return blst;
  }

  private static boolean isMac() {
    return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).startsWith("mac");
  }

  private static String platformDirectory() {
    final String os = System.getProperty("os.name", "");
    final String arch = System.getProperty("os.arch", "").toLowerCase(Locale.ROOT);
    final String system = isMac() ? "Mac" : os.equalsIgnoreCase("linux") ? "Linux" : null;
    final String machine =
        switch (arch) {
          case "aarch64", "arm64" -> "aarch64";
          case "amd64", "x86_64" -> isMac() ? "x86_64" : "amd64";
          default -> null;
        };
    if (system == null || machine == null) {
      throw new IllegalStateException("Unsupported platform for blst: " + os + "/" + arch);
    }
    return system + "/" + machine;
  }

  private static String libraryName() {
    return isMac() ? "libblst.dylib" : "libblst.so";
  }
}
