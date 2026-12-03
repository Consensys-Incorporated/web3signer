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
package tech.pegasys.web3signer.commandline.subcommands;

import tech.pegasys.web3signer.commandline.VersionProvider;
import tech.pegasys.web3signer.enclave.host.DevKeyReleaseBroker;
import tech.pegasys.web3signer.enclave.transport.EnclaveAddress;

import java.io.IOException;
import java.io.PrintWriter;
import java.nio.file.AccessDeniedException;
import java.nio.file.FileSystemException;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.time.Duration;
import java.util.concurrent.Callable;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import picocli.CommandLine.Command;
import picocli.CommandLine.HelpCommand;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.ParameterException;
import picocli.CommandLine.Spec;

@Command(
    name = EnclaveSubCommand.COMMAND_NAME,
    description =
        "Experimental: tools for the enclave signer (seal keys, provision an enclave, status).",
    subcommands = {
      HelpCommand.class,
      EnclaveSealSubCommand.class,
      EnclaveProvisionSubCommand.class,
      EnclaveStatusSubCommand.class
    },
    versionProvider = VersionProvider.class,
    mixinStandardHelpOptions = true)
public class EnclaveSubCommand implements Runnable {
  private static final Logger LOG = LogManager.getLogger();
  public static final String COMMAND_NAME = "enclave";

  @Spec private CommandSpec spec;

  @Override
  public void run() {
    throw new ParameterException(spec.commandLine(), "Missing required subcommand");
  }

  /** Shared plumbing of the enclave tools: exit codes, errors, option checks. */
  @Command(
      subcommands = {HelpCommand.class},
      versionProvider = VersionProvider.class,
      mixinStandardHelpOptions = true)
  abstract static class Tool implements Callable<Integer> {
    // short, so that a --wait-seconds deadline holds when packets to the enclave are dropped
    static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(2);
    // the enclave client takes timeouts in int milliseconds
    static final int MAX_SECONDS = Integer.MAX_VALUE / 1000;

    @Spec CommandSpec spec;

    PrintWriter out() {
      return spec.commandLine().getOut();
    }

    PrintWriter err() {
      return spec.commandLine().getErr();
    }

    abstract int execute() throws Exception;

    @Override
    public Integer call() {
      try {
        return execute();
      } catch (final ParameterException e) {
        throw e;
      } catch (final InterruptedException e) {
        Thread.currentThread().interrupt();
        err().println("Interrupted");
        return 1;
      } catch (final Exception e) {
        err().println("Error: " + describe(e));
        printStackTraceAtDebug(e);
        return 1;
      } catch (final OutOfMemoryError e) {
        // most likely scrypt keystores, each of which can take hundreds of MB to decrypt
        err()
            .println(
                "Error: out of memory. Give the JVM a larger heap, for example with"
                    + " JAVA_OPTS=-Xmx4g");
        return 1;
      }
    }

    void printStackTraceAtDebug(final Throwable e) {
      if (LOG.isDebugEnabled()) {
        e.printStackTrace(err());
      }
    }

    /** The message of {@code e} and of each cause that adds something. */
    String describe(final Throwable e) {
      final StringBuilder text = new StringBuilder(reason(e));
      for (Throwable cause = e.getCause(); cause != null; cause = cause.getCause()) {
        final String reason = reason(cause);
        if (!text.toString().contains(reason)) {
          text.append(": ").append(reason);
        }
      }
      return text.toString();
    }

    /** A file system exception's message is often just the path, so say what went wrong. */
    private String reason(final Throwable e) {
      if (e instanceof NoSuchFileException f) {
        return "no such file " + f.getFile();
      }
      if (e instanceof AccessDeniedException f) {
        return "permission denied for " + f.getFile();
      }
      if (e instanceof FileSystemException f && f.getReason() == null) {
        return f.getClass().getSimpleName() + " " + f.getMessage();
      }
      return e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
    }

    EnclaveAddress address(final String value) {
      try {
        return EnclaveAddress.parseConnect(value);
      } catch (final IllegalArgumentException e) {
        throw new ParameterException(spec.commandLine(), e.getMessage());
      }
    }

    /**
     * A required option. Checked here and not with picocli's {@code required}, which fails the
     * parse before a value from {@code --config-file} can be applied.
     */
    <T> T required(final T value, final String optionAndLabel) {
      if (value == null) {
        throw new ParameterException(
            spec.commandLine(), "Missing required option: '" + optionAndLabel + "'");
      }
      return value;
    }

    <T> T require(final T value, final String option, final String reason) {
      if (value == null) {
        throw new ParameterException(spec.commandLine(), option + " is required " + reason);
      }
      return value;
    }

    Duration seconds(final int value, final String option, final int minimum) {
      if (value < minimum) {
        throw new ParameterException(
            spec.commandLine(), option + " must be at least " + minimum + ", not " + value);
      }
      if (value > MAX_SECONDS) {
        throw new ParameterException(
            spec.commandLine(), option + " must be at most " + MAX_SECONDS + ", not " + value);
      }
      return Duration.ofSeconds(value);
    }

    /** Rejects {@code option} when it was given although {@code reason} says it is unused. */
    void rejectIfGiven(final Object value, final String option, final String reason) {
      if (value != null) {
        throw new ParameterException(spec.commandLine(), option + " is not used " + reason);
      }
    }

    DevKeyReleaseBroker devBroker(final Path masterKeyFile, final String reason)
        throws IOException {
      return DevKeyReleaseBroker.fromFile(require(masterKeyFile, "--dev-master-key-file", reason));
    }
  }
}
