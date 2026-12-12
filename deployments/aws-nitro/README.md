# Web3Signer with an AWS Nitro Enclave signer

This guide moves your BLS validator keys into an
[AWS Nitro Enclave](https://docs.aws.amazon.com/enclaves/latest/user/nitro-enclave.html) next to
Web3Signer. It is written for someone who already runs Web3Signer.

> **Status: experimental.** The `--Xenclave-signer-*` options are hidden and can change without
> notice. The guide was followed end to end on 2026-11-18 in `us-east-1`, on an `m5.xlarge` with
> Amazon Linux 2023.12.20261109 (kernel 6.18.56), Nitro CLI 1.5.0, Docker 25.0.14, Amazon Corretto
> 25.0.5 and RDS for PostgreSQL 17.9, with 10,000 test keys on the Hoodi network.

## What changes for you

- Your keys exist in plaintext only inside the enclave. The instance holds them encrypted, in a
  bundle that AWS KMS opens only for the enclave image you approved, on the instance you named.
- Web3Signer runs as before, with your slashing protection database, and asks the enclave for each
  signature. It also loads your keys into the enclave, from the bundle, and again after every
  enclave restart.
- Only a process with Web3Signer's client certificate can use the keys, and Web3Signer talks only
  to an enclave that proved its image. The enclave signs under eth2 domains and nothing else: it
  reads blocks and attestations itself, but for the other message types it signs the object root it
  is sent. Root on the instance can still read that certificate's key, and slashing protection
  still rests on Web3Signer, so protect the instance as you do today.
- Every rebuild of the enclave image changes its measurement (PCR0), and the KMS key policy must be
  updated before the new image can load keys.
- `/api/v1/eth2/ext/sign` does not work with enclave keys: it answers 400. Commit-boost does not
  support enclave keys.

[DESIGN.md](DESIGN.md) explains how it works, what it protects and how to split the set-up between
people in production. You do not need it to follow this guide.

## Before you start

You need:

- An x86_64 instance type that supports Nitro Enclaves
  ([list](https://docs.aws.amazon.com/enclaves/latest/user/nitro-enclave.html#nitro-enclave-reqs)),
  with at least 4 vCPUs, running Amazon Linux 2023. The enclave takes 2 vCPUs and 1 GiB.
- An instance profile attached to the instance. Its role needs no IAM policy, since the key policy
  grants what it needs. The instance must reach the KMS endpoint of its region, through a NAT or
  a VPC endpoint.
- Your slashing protection database, reachable from the instance over TLS, with the Web3Signer
  schema loaded ([how](https://docs.web3signer.consensys.com/how-to/configure-slashing-protection)).
  A replacement instance must use the same database.
- Your validator keystores (EIP-2335) and their passwords, on a machine you trust that is not the
  instance. You seal the keys there. That machine needs the AWS CLI v2, `jq`, `envsubst` (from
  gettext), `python3`, Java 25, this repository at the release tag in `~/web3signer`, and the
  release's distribution with `web3signer` on the `PATH` (step 2 shows how to get both).
- An IAM role for yourself, on that machine, with `kms:CreateKey`, `kms:CreateAlias` on
  `alias/w3s-enclave-*`, and the EC2 permissions to stop, start and change the instance. It must
  not be the instance role.

## Variables

The commands use these variables. Set them in every shell, on the instance and on your machine, and
fill in the values in `<angle brackets>`. The commands work in bash and zsh; in zsh, run
`setopt interactivecomments` first, since some commands carry comments.

On your machine the commands need your role's credentials, from step 1 on. For an IAM Identity
Center profile, log in there first:

```bash
aws sso login --profile <profile>
```

```bash
export AWS_PROFILE=<profile>                     # on your machine only, for an IAM Identity Center profile
export AWS_REGION=<region>                       # region of the instance and of the KMS key
RELEASE=<release tag>                            # the Web3Signer release you install, e.g. 26.12.0
ENCLAVE_DIGEST=<sha256:…>                        # the enclave image digest in that release's notes
ENCLAVE_NAME=web3signer-enclave
ENCLAVE=vsock:16:5000                            # enclave CID 16, signer port 5000
EIF=/opt/web3signer-enclave/web3signer-enclave.eif
BUNDLE=/etc/web3signer/keys.bundle.json
W3S=/opt/web3signer/bin/web3signer               # on the instance; on your machine run web3signer
# Web3Signer's client certificate, for enclave status and provision on the instance
ENCLAVE_TLS=(--tls-keystore-file=/etc/web3signer/enclave-client.p12
  --tls-keystore-password-file=/etc/web3signer/enclave-client.p12.password)
INSTANCE_ID=<instance id>
ACCOUNT=<account id>
export ADMIN_ARN=<ARN of the IAM role you use on your machine>   # manages the KMS key
export OPERATOR_ARN=$ADMIN_ARN                   # seals keys: the same role
export PARENT_ROLE_ARN=arn:aws:iam::${ACCOUNT}:role/<role of the instance profile>   # braces: zsh reads $ACCOUNT:r as a modifier
```

From step 2 on, also set `PCR0`, the image measurement that step gives, in every shell. Leave
`AWS_PROFILE` unset on the instance: there the AWS CLI, Web3Signer and `provision` use the instance
role.

`PARENT_ROLE_ARN` is the IAM role of the instance profile, not the session ARN that
`aws sts get-caller-identity` prints on the instance (`…:assumed-role/<role>/<instance id>`).
`ADMIN_ARN` is the role your AWS credentials on your machine use. `aws sts get-caller-identity`
there prints `…:assumed-role/<name>/…`, and
`aws iam get-role --role-name <name> --query Role.Arn --output text` prints its ARN. If you may not
call `iam:GetRole`, an IAM Identity Center role's ARN is
`arn:aws:iam::<account>:role/aws-reserved/sso.amazonaws.com/<region>/<name>`, without the region
part when Identity Center is hosted in `us-east-1`.

`ADMIN_ARN` is the only role that can ever change the key policy. Never delete it. For an IAM
Identity Center role, never remove the last assignment of its permission set: the role is then
recreated under a new name, and nobody can change the policy again without AWS Support
([why](DESIGN.md#the-key-policy)).

If your terminal wraps long lines, for example an SSM Session Manager session, paste one command at
a time.

## 1. Prepare the instance

1. Enable enclaves, from your machine. For a new instance add `--enclave-options 'Enabled=true'`
   to `aws ec2 run-instances`. For an existing one:

   ```bash
   aws ec2 stop-instances --instance-ids "$INSTANCE_ID"
   aws ec2 wait instance-stopped --instance-ids "$INSTANCE_ID"
   aws ec2 modify-instance-attribute --instance-id "$INSTANCE_ID" --enclave-options Enabled=true
   aws ec2 start-instances --instance-ids "$INSTANCE_ID"
   ```

   The rest of this step runs on the instance.

2. Install the Nitro Enclaves CLI, Docker and the tools this guide uses, and add your user to the
   groups `ne` and `docker`. Log out and in again afterwards
   ([reference](https://docs.aws.amazon.com/enclaves/latest/user/nitro-enclave-cli-install.html)).

   ```bash
   sudo dnf install -y aws-nitro-enclaves-cli aws-nitro-enclaves-cli-devel docker jq git \
     java-25-amazon-corretto-devel
   sudo usermod -aG ne "$USER"
   sudo usermod -aG docker "$USER"
   ```

3. Reserve CPUs and memory for the enclave. Set these two lines in
   `/etc/nitro_enclaves/allocator.yaml`, then start the allocator and Docker:

   ```yaml
   memory_mib: 1024
   cpu_count: 2
   ```

   ```bash
   sudo systemctl enable --now nitro-enclaves-allocator.service
   sudo systemctl enable --now docker
   ```

   If the allocator fails, raise `memory_mib` or restart the instance; it works best soon after boot.
   If the allocator was already running, apply the change with `sudo systemctl restart nitro-enclaves-allocator.service`.

4. Create the service user and the directories:

   ```bash
   sudo useradd --system --create-home --home-dir /var/lib/web3signer --shell /sbin/nologin web3signer
   sudo mkdir -p /opt/web3signer /opt/web3signer-enclave /etc/web3signer /var/lib/web3signer/keys
   sudo chown -R web3signer: /var/lib/web3signer
   ```

5. Create Web3Signer's client certificate. The bundle you seal in step 4 names it, and the enclave
   then serves only a client that presents it. Its key stays on the instance:

   ```bash
   openssl rand -hex 32 |
     sudo install -m 0640 -o root -g web3signer /dev/stdin /etc/web3signer/enclave-client.p12.password
   sudo keytool -genkeypair -alias client -keyalg EC -groupname secp256r1 -sigalg SHA256withECDSA \
     -dname "CN=web3signer enclave client" -ext EKU=clientAuth -ext KU=digitalSignature \
     -validity 3650 -storetype PKCS12 -keystore /etc/web3signer/enclave-client.p12 \
     -storepass:file /etc/web3signer/enclave-client.p12.password
   sudo chgrp web3signer /etc/web3signer/enclave-client.p12
   sudo chmod 0640 /etc/web3signer/enclave-client.p12
   sudo keytool -exportcert -rfc -alias client -keystore /etc/web3signer/enclave-client.p12 \
     -storepass:file /etc/web3signer/enclave-client.p12.password > ~/enclave-client.pem
   ```

   Copy `enclave-client.pem` to your machine; it holds no secret. The certificate is valid for 10
   years. The enclave checks it whenever a connection opens, so after it expires Web3Signer cannot
   open new connections: [replace it](#replace-the-client-certificate) before. To replace it without
   sealing again, use a CA of your own ([how](DESIGN.md#the-connection-to-the-enclave)).

   With OpenSSL instead, make a self-signed certificate with `openssl req -x509` and put it with its
   key into a keystore of its own with `openssl pkcs12 -export`. The keystore must hold this one
   key only.

Run Web3Signer directly on the host, not in a container: Docker's default seccomp profile does not
allow vsock sockets.

**Before you go on:**

- [ ] `nitro-cli describe-enclaves` prints `[]`.
- [ ] `systemctl is-active nitro-enclaves-allocator docker` prints `active` twice.
- [ ] `enclave-client.pem` is on your machine.

## 2. Install Web3Signer and the enclave image

On the instance. Both come from the release: the distribution from its downloads, and the enclave
image from Docker Hub, by the digest in its release notes. In production, build the EIF on a
machine you trust and copy it over ([why](DESIGN.md#splitting-the-roles-for-production)).

1. Check out this repository at the release tag, for the deployment files the guide uses. Do the
   same on your own machine, for the KMS key policy template.

   ```bash
   git clone --depth 1 --branch "$RELEASE" https://github.com/Consensys/web3signer.git ~/web3signer
   ```

2. Download, check and install the distribution. Install it on your own machine too, for sealing;
   on macOS check it with `shasum -a 256 -c` instead of `sha256sum -c`.

   ```bash
   cd ~
   curl -fsSLO "https://github.com/Consensys/web3signer/releases/download/$RELEASE/web3signer-$RELEASE.tar.gz"
   curl -fsSLO "https://github.com/Consensys/web3signer/releases/download/$RELEASE/web3signer-$RELEASE.tar.gz.sha256"
   sha256sum -c "web3signer-$RELEASE.tar.gz.sha256"
   sudo tar -xzf "web3signer-$RELEASE.tar.gz" -C /opt/web3signer --strip-components=1
   ```

   The release notes also show how to check that the file was built by the release workflow.

3. Pull the enclave image by its digest, build the EIF from it and install it with its start
   script. The digest names exactly the image the release published, while a tag such as
   `$RELEASE-nitro-enclave` can move. Keep the EIF out of `/tmp`: on Amazon Linux 2023 it is held in
   memory.

   ```bash
   docker pull "consensys/web3signer@$ENCLAVE_DIGEST"
   docker tag "consensys/web3signer@$ENCLAVE_DIGEST" "web3signer-enclave:$RELEASE"
   nitro-cli build-enclave --docker-uri "web3signer-enclave:$RELEASE" --output-file ~/web3signer-enclave.eif
   sudo install -m 0644 ~/web3signer-enclave.eif "$EIF"
   sudo install -m 0755 ~/web3signer/deployments/aws-nitro/run-enclave.sh /opt/web3signer-enclave/
   ```

   [docker/README.md](../../docker/README.md#verifying-image-signatures-and-attestations) shows how
   to check the image's signature before you build from it.

   To build from source instead, clone the repository with its tags, then at the release tag run
   `./gradlew distTar` for the distribution and
   `docker build -f docker/Dockerfile.enclave -t web3signer-enclave:$RELEASE .` for the image. The
   version string comes from the nearest release tag, so a fork needs the tags fetched first
   (`git fetch https://github.com/Consensys/web3signer.git --tags`).

4. Read the image's measurement. Every new image changes it:

   ```bash
   PCR0=$(nitro-cli describe-eif --eif-path "$EIF" | jq -r '.Measurements.PCR0')
   echo "$PCR0"
   ```

**Before you go on:**

- [ ] `$W3S --version` prints the release you installed.
- [ ] `$PCR0` is 96 hex characters. Set it on your machine too.

## 3. Create the KMS key

On your machine, with your role's credentials and this repository checked out at the release tag in
`~/web3signer`.
The key policy accepts only an enclave with your image's PCR0 on your instance, and refuses an
enclave in debug mode.

1. Define `policy`, which fills in `kms-key-policy.json.tmpl`. Later changes to the key policy use
   it too. Its first argument is the PCR0, or two separated by a comma while you switch images; the
   second is the instance id. It fails, and prints no policy, on a PCR0 that is not 96 hex
   characters or when it cannot compute the PCR4:

   ```bash
   policy() {
     local pcr4
     pcr4=$([ -n "${2:-}" ] && python3 -c 'import hashlib, sys; print(hashlib.sha384(bytes(48) + sys.argv[1].encode()).hexdigest())' "$2") ||
       { echo "policy: give an instance id, and install python3" >&2; return 1; }
     PCR0="$1" PCR4="$pcr4" envsubst < ~/web3signer/deployments/aws-nitro/kms-key-policy.json.tmpl |
       jq '(.Statement[] | select(.Sid == "DecryptOnlyForTheMeasuredEnclave")
             | .Condition.StringEqualsIgnoreCase."kms:RecipientAttestation:ImageSha384") |= (split(",")
             | if length > 0 and all(test("^[0-9a-fA-F]{96}$")) then (if length == 1 then .[0] else . end)
               else error("policy: PCR0 must be 96 hex characters") end)'
   }
   ```

2. Create the key:

   ```bash
   policy "$PCR0" "$INSTANCE_ID" > w3s-enclave-prod-policy.json &&
     KEY_ID=$(aws kms create-key --description "web3signer enclave signer" \
       --policy file://w3s-enclave-prod-policy.json --query KeyMetadata.KeyId --output text) &&
     aws kms create-alias --alias-name alias/w3s-enclave-prod --target-key-id "$KEY_ID"
   ```

   To tag the key, add for example
   `--tags TagKey=Project,TagValue=<value>` to `create-key`, which needs `kms:TagResource`.

**Before you go on:**

- [ ] `aws kms describe-key --key-id alias/w3s-enclave-prod --query KeyMetadata.KeyState` prints
  `"Enabled"`.

## 4. Seal the validator keys

On your machine, **never on the instance**: while sealing, the BLS secrets and the plaintext data
key are in memory together. The machine needs the Web3Signer distribution (Java 25), access to the
KMS endpoint of `$AWS_REGION`, and your role's credentials from the AWS SDK default chain, as in
[Variables](#variables).

1. Seal your keys. Use one password file per keystore (`<keystore name>.txt`) with
   `--keystores-passwords-path`, or one for all with `--keystores-password-file`:

   ```bash
   web3signer enclave seal --platform=aws-nitro --aws-region="$AWS_REGION" \
     --aws-kms-key-id=alias/w3s-enclave-prod \
     --keystores-path=<keystores directory> --keystores-passwords-path=<passwords directory> \
     --trust-certificate-file=enclave-client.pem --output=keys.bundle.json
   ```

   The bundle must hold every key the enclave should sign with: after each enclave restart
   Web3Signer loads only `$BUNDLE`. Sealing fails on a keystore it cannot decrypt, on invalid JSON,
   on a duplicate key and on an empty input; other JSON files such as `deposit_data-*.json` are
   skipped. Only a client certificate that the certificate in `--trust-certificate-file` accepts can
   use the keys: that certificate itself, or for a CA, every certificate that it or a CA below it
   issues, unless an extended key usage leaves out TLS client authentication
   ([how](DESIGN.md#the-connection-to-the-enclave)). It must be valid now. Seal a CA only if it
   issues Web3Signer's client certificates and nothing else.

2. Seal 100 throwaway keys under the same key. Step 5 checks the key policy with them, so your real
   keys reach the instance only after the check passes:

   ```bash
   python3 -c 'import secrets; r = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001; print("\n".join(f"{secrets.randbelow(r - 1) + 1:064x}" for _ in range(100)))' > raw-keys.txt
   web3signer enclave seal --platform=aws-nitro --aws-region="$AWS_REGION" \
     --aws-kms-key-id=alias/w3s-enclave-prod --raw-keys-file=raw-keys.txt \
     --trust-certificate-file=enclave-client.pem --output=check.bundle.json
   rm raw-keys.txt
   ```

3. Copy `check.bundle.json` to your home directory on the instance. Keep `keys.bundle.json` on your
   machine for now. A bundle holds no plaintext secret, but keep it as carefully as your keystores:
   without it the keys cannot be loaded again.

**Before you go on:**

- [ ] `seal` printed the number of keys you expected for `keys.bundle.json`, and 100 for
  `check.bundle.json`.
- [ ] `check.bundle.json` is on the instance and `raw-keys.txt` is gone.

## 5. Start the enclave and check the key policy

On the instance. Web3Signer loads the keys into the enclave itself (step 6), but this step uses
`web3signer enclave provision`, which does the same once and prints each failure, to check the key
policy before Web3Signer runs. It runs as `web3signer`, with Web3Signer's client certificate.

1. Start the enclave and load the throwaway keys:

   ```bash
   sudo install -m 0640 -o root -g web3signer ~/check.bundle.json /etc/web3signer/check.bundle.json
   nitro-cli run-enclave --enclave-name "$ENCLAVE_NAME" --eif-path "$EIF" \
     --cpu-count 2 --memory 1024 --enclave-cid 16
   sudo -u web3signer $W3S enclave provision --address=$ENCLAVE \
     --bundle=/etc/web3signer/check.bundle.json "${ENCLAVE_TLS[@]}"
   sudo -u web3signer $W3S enclave status --address=$ENCLAVE "${ENCLAVE_TLS[@]}" --min-keys=100
   ```

   `provision` takes the KMS key and its region from the bundle. Before it asks KMS for the data
   key, it checks that the instance role cannot open the data key without an enclave, and stops if
   it can. It also checks that the enclave's attestation document carries its nonce and the TLS key
   of its connection, and hands the enclave the bundle's trust certificate before the keys: the
   first one an enclave installs makes `provision`'s connection trusted, and `provision` loads the
   keys on it. It is additive: running it again reports the keys as duplicates. `status` prints
   `trust certificate installed` once a bundle was loaded.

2. Check that an enclave in debug mode gets nothing. A debug enclave has a console, so it must
   never receive keys:

   ```bash
   nitro-cli terminate-enclave --enclave-name "$ENCLAVE_NAME"
   nitro-cli run-enclave --enclave-name "$ENCLAVE_NAME" --eif-path "$EIF" \
     --cpu-count 2 --memory 1024 --enclave-cid 16 --debug-mode
   sudo -u web3signer $W3S enclave provision --address=$ENCLAVE \
     --bundle=/etc/web3signer/check.bundle.json "${ENCLAVE_TLS[@]}"
   nitro-cli terminate-enclave --enclave-name "$ENCLAVE_NAME"
   ```

   `provision` must fail with `KMS refused to release the data key to the enclave` and
   `no resource-based policy allows the kms:Decrypt action`.

3. Start the enclave in production mode again, as in item 1, without `provision`. Leave it running
   for step 6, where Web3Signer loads the throwaway keys into it.

**Before you go on:**

- [ ] The debug enclave was refused.
- [ ] The production enclave held 100 keys in item 1, and a new one is running.

## 6. Configure and start Web3Signer

On the instance.

1. Install the configuration file and point it at your database:

   ```bash
   sudo install -m 0644 ~/web3signer/deployments/aws-nitro/config.yaml.example /etc/web3signer/config.yaml
   sudo sed -i -e 's/<db-host>/<database host>/' -e 's/<db-name>/<database name>/' \
     -e 's/<db-user>/<database user>/' /etc/web3signer/config.yaml
   printf 'Database password: '; read -rs DB_PASSWORD; echo
   printf 'WEB3SIGNER_ETH2_SLASHING_PROTECTION_DB_PASSWORD=%s\n' "$DB_PASSWORD" |
     sudo install -m 0640 -o root -g web3signer /dev/stdin /etc/web3signer/web3signer.env
   unset DB_PASSWORD
   ```

   - The database URL expects the RDS certificate bundle at
     `/etc/web3signer/rds-global-bundle.pem`. For RDS, install it; for another database, change
     `sslrootcert` instead:

     ```bash
     curl -fsS https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem |
       sudo install -m 0644 /dev/stdin /etc/web3signer/rds-global-bundle.pem
     ```

   - The `eth2.Xenclave-signer-*` lines are the enclave options: its address, Web3Signer's client
     certificate from step 1, and the bundle, `$BUNDLE`. Everything else is ordinary Web3Signer
     configuration: set `eth2.network`, and for a validator client on another host,
     `http-listen-host`, `http-host-allowlist` and TLS.
   - `key-config-path` points at an empty directory. Remove each key's local copy once it is
     sealed: a key found both on disk and in the enclave keeps its local signer, with only a
     `Duplicate key found while loading` warning.

2. Install the throwaway bundle as `$BUNDLE` for now, and start Web3Signer in the foreground, as the
   service will run it:

   ```bash
   sudo install -m 0640 -o root -g web3signer /etc/web3signer/check.bundle.json "$BUNDLE"
   sudo systemd-run --pty --quiet --collect --uid=web3signer --gid=web3signer \
     -p EnvironmentFile=/etc/web3signer/web3signer.env \
     -p Environment=JAVA_HOME=/usr/lib/jvm/java-25-amazon-corretto.x86_64 \
     $W3S --config-file=/etc/web3signer/config.yaml eth2
   ```

   At start Web3Signer checks the bundle and the keystore, without calling KMS. It then loads the
   bundle into the enclave, as `provision` does, and logs `Provisioned the enclave signer`.

3. In another terminal, check that it sees the throwaway keys and that the enclave signs. A RANDAO
   reveal is not slashable, so it adds no signing history to your database. Web3Signer does list
   the 100 throwaway keys in its validators table, which is harmless. The fork values are Hoodi's;
   any values work for this check:

   ```bash
   curl -s http://127.0.0.1:9000/api/v1/eth2/publicKeys | jq length       # 100
   curl -s http://127.0.0.1:9000/healthcheck | jq .status                 # "UP"
   PK=$(curl -s http://127.0.0.1:9000/api/v1/eth2/publicKeys | jq -r '.[0]')
   jq -n '{type: "RANDAO_REVEAL", randao_reveal: {epoch: "60000"}, fork_info: {
     fork: {previous_version: "0x60000910", current_version: "0x70000910", epoch: "50688"},
     genesis_validators_root: "0x212f13fc4df078b6cb7db228f1c8307566dcecf900867401a92023d7ba99cb5f"}}' > randao.json
   curl -s -H 'Content-Type: application/json' -d @randao.json \
     "http://127.0.0.1:9000/api/v1/eth2/sign/$PK"; echo                    # a signature
   ```

4. Stop Web3Signer with Ctrl-C.

**Before you go on:**

- [ ] Web3Signer listed 100 keys, was UP, and returned a signature.

## 7. Run as services

On the instance. `web3signer-enclave.service` runs `run-enclave.sh`, which terminates a leftover
enclave of the same name, starts the enclave and stays in the foreground while it runs; the unit
starts a new one 5 s after it stops. It never handles keys. `web3signer.service` runs Web3Signer,
which loads `$BUNDLE` into every new enclave by itself.

1. Stop the enclave you started by hand. The units run as `web3signer`, which cannot stop another
   user's enclave:

   ```bash
   nitro-cli terminate-enclave --enclave-name "$ENCLAVE_NAME"
   ```

2. Copy `keys.bundle.json` from your machine to your home directory on the instance, and install it
   in place of the throwaway bundle:

   ```bash
   sudo install -m 0640 -o root -g web3signer ~/keys.bundle.json "$BUNDLE"
   ```

3. Install and start the units:

   ```bash
   cd ~/web3signer/deployments/aws-nitro
   sudo install -m 0644 web3signer-enclave.service web3signer.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now web3signer-enclave.service web3signer.service
   ```

   To change `ENCLAVE_CPUS`, `ENCLAVE_MEMORY_MIB` or `EIF`, set them in a drop-in
   (`sudo systemctl edit web3signer-enclave.service`), within what `allocator.yaml` reserves. Leave
   the enclave name and CID as they are: the unit's `ExecStopPost` and `config.yaml` use them too.

What happens next:

- **Web3Signer asks the enclave for its status every 5 s.** When the enclave runs a boot that
  Web3Signer has not provisioned, holds no keys, or `$BUNDLE` was reread and not loaded yet,
  Web3Signer provisions it: it checks the enclave's attestation, has KMS release the data key to
  the enclave, loads the bundle, and loads its signers at once. It keeps the enclave's attested TLS
  key in memory, and its signing connections accept no other key.
- **On a reboot**, both units start. Web3Signer provisions the enclave as soon as it answers.
- **When the enclave stops**, the unit starts a new one, and Web3Signer provisions it at its next
  status request, about 10 to 15 s after the stop. Web3Signer keeps running; signing answers 503
  `Signer unavailable` until the keys are back.
- **An enclave stuck on a request is replaced**: the signer stops itself when a request runs longer
  than 30 s (5 min for `LOAD_KEYS`). It says why only on the enclave's console, which only a debug
  enclave has. The host logs no more than `enclave <name> is no longer running`, as when the signer
  runs out of memory or crashes, so a restart that nothing else explains can be any of the three.
- **An enclave whose JVM or kernel stalls is not replaced**: the watchdog stalls with it. The
  enclave keeps running without answering, and the `enclave-signer` check of `/healthcheck` is DOWN
  with `Signer unavailable`. Restart it with `sudo systemctl restart web3signer-enclave`.
- **When Web3Signer restarts**, the enclave keeps its keys. Web3Signer provisions it once more, to
  learn its attested TLS key: one KMS release, and every key counts as a duplicate.
- **Keys loaded by someone else**, for example with `provision`, are picked up within about 5 s.
- **A failed provisioning never restarts anything.** When the enclave cannot be reached, Web3Signer
  tries again at its next status request. When the enclave, KMS or a check refuses, it waits 30 s,
  then twice as long after each further refusal, up to 5 min. That includes an enclave that
  refuses Web3Signer's client certificate at a status request: `provisioning` turns `FAILED`, and
  Web3Signer recovers by itself once the enclave accepts that certificate again. A new keystore for
  Web3Signer takes a restart of Web3Signer, which reads it only when it starts. The health check
  shows why ([Monitor](#monitor)).

**Before you go on:**

- [ ] `systemctl is-active web3signer-enclave web3signer` prints `active` twice.
- [ ] `curl -s http://127.0.0.1:9000/api/v1/eth2/publicKeys | jq length` prints the number of your
  keys, not 100.
- [ ] `curl -s http://127.0.0.1:9000/healthcheck | jq .status` prints `"UP"`.
- [ ] You can delete `check.bundle.json` from your home directory and from `/etc/web3signer`.

## Operate

### Add or remove keys

1. On your machine, seal all the keys you want, old and new, into one bundle, as in step 4. A
   bundle with only the new keys would lose the old ones at the next enclave restart.
2. Copy it to your home directory on the instance, install it as `$BUNDLE`, and have Web3Signer
   read it again. The `POST` must print `202`:

   ```bash
   sudo install -m 0640 -o root -g web3signer ~/keys.bundle.json "$BUNDLE"
   curl -s -o /dev/null -w '%{http_code}\n' -X POST http://127.0.0.1:9000/reload   # 202
   curl -s http://127.0.0.1:9000/reload | jq .               # "completed" once done
   ```

   `409` means another reload is running, and `GET /reload` then shows that one: wait until its
   `status` is no longer `running`, then `POST` again. Only a reload you started with a `202` read
   your new bundle.

   `/reload` loads the new bundle into the running enclave, which only adds keys, then reloads the
   signers. The enclave opens every entry, also those of keys it already holds, so a damaged entry
   shows here and not only at the next enclave restart. If loading fails, `/reload` reports
   `completed_with_errors` with the reason in `lastError`, and Web3Signer keeps trying at its
   status requests. If the new bundle does not read, Web3Signer keeps the bundle it read before;
   `lastError` names the file and the position of the error. After you fix the file, `POST /reload`
   again, until it answers `202`.
3. To remove keys, first check that step 2 succeeded: `GET /reload` shows `completed`, and
   Web3Signer logged `Provisioning the enclave signer with <n> keys of the reread bundle` with the
   number of keys of the new bundle. Only then restart the enclave, so that Web3Signer loads the new
   bundle into an empty enclave:

   ```bash
   sudo systemctl restart web3signer-enclave
   ```

   Web3Signer loads the bundle it read last: a restart without step 2, or after a bundle that did
   not read, brings the removed keys back.

An enclave holds at most 131,072 keys. When it holds (close to) that many, step 2 cannot replace
keys: the new keys would take it past the limit, and `/reload` reports `KEY_LIMIT_REACHED`. Replace
the bundle cold instead. Web3Signer cannot sign for about 20 s:

```bash
sudo install -m 0640 -o root -g web3signer ~/keys.bundle.json "$BUNDLE"
sudo systemctl stop web3signer
sudo systemctl restart web3signer-enclave       # an empty enclave
sudo systemctl start web3signer                 # provisions it with the new bundle
sudo -u web3signer $W3S enclave status --address=$ENCLAVE "${ENCLAVE_TLS[@]}" \
  --wait-seconds=60 --min-keys=<number of keys in the new bundle>
```

When a key leaves the enclave while Web3Signer runs, Web3Signer disables it in the slashing
protection database, as it does for a keystore removed before a `/reload`. A key you seal in again
later, or every key after the enclave briefly held the wrong bundle, then gets 412 for blocks and
attestations, and Web3Signer logs `Signing attempted for disabled validator`. Enable such a key
again in the database:

```sql
UPDATE validators SET enabled = true WHERE public_key = decode('<public key without 0x>', 'hex');
```

### What enclave keys refuse

The enclave computes the signing root of every request itself and compares it with the one
Web3Signer sent. For blocks and attestations Web3Signer sends the block header or attestation data,
and the enclave hashes it. For the other message types it sends the message's object root and type,
so the enclave fixes the domain but not what the root stands for. The enclave refuses a request
whose root differs. Web3Signer then answers 500 and logs `SIGNING_ROOT_MISMATCH`, which means
Web3Signer and the enclave disagree about the message. Web3Signer answers 400 with the reason for
the signing extension, which an enclave key can never sign. Commit-boost does not offer enclave
keys.

Web3Signer sends validator registrations and builder authorisations with the network's genesis
fork version, and deposits with the genesis fork version in the deposit itself. All three use a
zero genesis validators root, whatever the request carries. The enclave signs with the fork
version it is sent, and does not check the fee recipients in validator registrations and proposer
preferences yet.

### Replace the client certificate

Do it before the certificate expires: the enclave checks it whenever a connection opens, so
Web3Signer cannot connect with an expired one, and does not start with one. Connections already
open keep working until they close. The old certificate keeps working with the old bundle until it
expires; if its key may be exposed, [retire it](#retire-a-client-certificate) instead.

1. On the instance, move the old keystore and its password aside and create a new one as in step 1,
   item 5. Web3Signer keeps the old one in memory until it restarts:

   ```bash
   sudo mv /etc/web3signer/enclave-client.p12 /etc/web3signer/enclave-client.p12.old
   sudo mv /etc/web3signer/enclave-client.p12.password /etc/web3signer/enclave-client.p12.password.old
   ```

2. On your machine, seal all your keys again with the new `enclave-client.pem`, as in step 4.
3. Copy the bundle to your home directory on the instance, install it, and restart the enclave with
   Web3Signer stopped. A running Web3Signer would load its old bundle into the new enclave, which
   then refuses the new one until it restarts. Web3Signer cannot sign for about 20 s:

   ```bash
   sudo install -m 0640 -o root -g web3signer ~/keys.bundle.json "$BUNDLE"
   sudo systemctl stop web3signer
   sudo systemctl restart web3signer-enclave
   sudo systemctl start web3signer
   ```

4. Once Web3Signer is UP, delete the two `.old` files.

With your own CA sealed as the trust certificate, issue the new certificate from that CA, replace
the keystore and restart `web3signer` only. The bundle stays valid, and the enclave accepts every
client certificate that the CA or a CA below it issues.

### Retire a client certificate

When the key of a client certificate may be exposed, or the certificate must stop working before it
expires, replacing it is not enough: KMS still releases the old bundle, and after any restart of the
enclave, whoever provisions it first chooses the trust certificate. The old bundle's KMS key must
stop working too. Your role also needs `kms:UpdateAlias` on `alias/w3s-enclave-*` for this.

1. On the instance, move the old keystore and its password aside and create a new one, as in item 1
   of [Replace the client certificate](#replace-the-client-certificate).
2. On your machine, with the [variables](#variables) and `policy` from step 3 defined, create a new
   KMS key with the same policy and seal all your keys under it for the new `enclave-client.pem`:

   ```bash
   OLD_KEY_ID=$(aws kms describe-key --key-id alias/w3s-enclave-prod --query KeyMetadata.KeyId --output text) &&
     policy "$PCR0" "$INSTANCE_ID" > w3s-enclave-prod-policy.json &&
     NEW_KEY_ID=$(aws kms create-key --description "web3signer enclave signer" \
       --policy file://w3s-enclave-prod-policy.json --query KeyMetadata.KeyId --output text) &&
     web3signer enclave seal --platform=aws-nitro --aws-region="$AWS_REGION" \
       --aws-kms-key-id="$NEW_KEY_ID" \
       --keystores-path=<keystores directory> --keystores-passwords-path=<passwords directory> \
       --trust-certificate-file=enclave-client.pem --output=keys.bundle.json
   ```

3. Point the alias at the new key and disable the old one. From then on KMS releases no bundle
   sealed under the old key, so the old bundle cannot be provisioned. The running enclave keeps its
   keys; if it restarts before item 4, it has none until then:

   ```bash
   aws kms update-alias --alias-name alias/w3s-enclave-prod --target-key-id "$NEW_KEY_ID" &&
     aws kms disable-key --key-id "$OLD_KEY_ID"
   ```

4. Install the new bundle and restart the enclave with Web3Signer stopped, as in item 3 of
   [Replace the client certificate](#replace-the-client-certificate), then delete the two `.old`
   files as in item 4.

`aws kms enable-key --key-id "$OLD_KEY_ID"` undoes item 3. Once no bundle sealed under the old key
is needed any more, schedule its deletion:
`aws kms schedule-key-deletion --key-id "$OLD_KEY_ID" --pending-window-in-days 30`.

### Switch to a new enclave image

Allow the old and the new PCR0 while you switch, so that an enclave restart never leaves you without
keys. The bundle stays valid.

1. On the instance, build the EIF from the new release's enclave image without installing it, keep
   a copy of the old one, and read the new PCR0. Set it as `NEW_PCR0` on your machine:

   ```bash
   NEW_RELEASE=<new release tag>
   NEW_ENCLAVE_DIGEST=<sha256:…>                  # the enclave image digest in its release notes
   docker pull "consensys/web3signer@$NEW_ENCLAVE_DIGEST"
   docker tag "consensys/web3signer@$NEW_ENCLAVE_DIGEST" "web3signer-enclave:$NEW_RELEASE"
   nitro-cli build-enclave --docker-uri "web3signer-enclave:$NEW_RELEASE" --output-file ~/web3signer-enclave-new.eif
   sudo cp "$EIF" "$EIF.old"
   nitro-cli describe-eif --eif-path ~/web3signer-enclave-new.eif | jq -r '.Measurements.PCR0'
   ```

2. On your machine, allow both, with the `policy` function of step 3:

   ```bash
   policy "$PCR0,$NEW_PCR0" "$INSTANCE_ID" > w3s-enclave-prod-policy.json &&
     KEY_ID=$(aws kms describe-key --key-id alias/w3s-enclave-prod --query KeyMetadata.KeyId --output text) &&
     aws kms put-key-policy --key-id "$KEY_ID" --policy-name default --policy file://w3s-enclave-prod-policy.json
   ```

3. On the instance, install the new image and restart the enclave. Web3Signer provisions it:

   ```bash
   sudo install -m 0644 ~/web3signer-enclave-new.eif "$EIF"
   sudo systemctl restart web3signer-enclave
   sudo -u web3signer $W3S enclave status --address=$ENCLAVE "${ENCLAVE_TLS[@]}" \
     --wait-seconds=60 --min-keys=<number of your keys>
   ```

   To go back before step 4, `sudo cp "$EIF.old" "$EIF"` and restart again.

4. On your machine, allow only the new PCR0:

   ```bash
   PCR0=$NEW_PCR0
   policy "$PCR0" "$INSTANCE_ID" > w3s-enclave-prod-policy.json &&
     KEY_ID=$(aws kms describe-key --key-id alias/w3s-enclave-prod --query KeyMetadata.KeyId --output text) &&
     aws kms put-key-policy --key-id "$KEY_ID" --policy-name default --policy file://w3s-enclave-prod-policy.json
   ```

### Move to another instance

The bundle and the client certificate stay valid: the new instance takes over both.

1. On the old instance, stop and disable both units, so that they do not start again on a reboot
   and only one instance ever signs:

   ```bash
   sudo systemctl disable --now web3signer.service web3signer-enclave.service
   ```

2. On your machine, pin the key to the new instance. Until then the new instance gets
   `AccessDeniedException`:

   ```bash
   INSTANCE_ID=<new instance id>
   policy "$PCR0" "$INSTANCE_ID" > w3s-enclave-prod-policy.json &&
     KEY_ID=$(aws kms describe-key --key-id alias/w3s-enclave-prod --query KeyMetadata.KeyId --output text) &&
     aws kms put-key-policy --key-id "$KEY_ID" --policy-name default --policy file://w3s-enclave-prod-policy.json
   ```

3. Attach the same instance profile to the new instance. On it, follow step 1 without item 5, and
   install the distribution and `run-enclave.sh` as in step 2. Copy the EIF and `/etc/web3signer`
   from the old instance, rather than building the EIF again, since a rebuild changes the PCR0.
   `/etc/web3signer` holds the bundle and Web3Signer's client keystore with its password: copy it
   over a channel you trust, keep its owners and modes, and delete the keystore from the old
   instance afterwards. Then install the units as in step 7.

To give the new instance a client certificate of its own instead, create it there (step 1, item 5)
and seal the keys again for it (step 4).

### Upgrade from a release without TLS to the enclave

A release whose enclave connection is TLS needs a client certificate, a bundle sealed with a trust
certificate, its own enclave image, new units and new configuration. Web3Signer and the enclave
image must be upgraded together: a mix of old and new shows as a timeout or
`Connection closed by peer`. Web3Signer cannot sign between steps 4 and 7. Keep the old bundle in
`/etc/web3signer-enclave` until step 8: the old release cannot read the new bundle. Until step 8
you can go back to the old release ([how](#to-go-back)).

1. On the instance, create Web3Signer's client certificate (step 1, item 5) and copy
   `enclave-client.pem` to your machine. Take `web3signer` out of the group `ne`, which older
   releases had it join; only the enclave unit needs the group, through its
   `SupplementaryGroups=ne`:

   ```bash
   sudo gpasswd -d web3signer ne
   ```

2. On your machine, set `NEW_RELEASE` to the new release tag, here and on the instance. Your
   machine already has `~/web3signer` at the old tag, so `git clone` into it fails: move it to the
   new tag as below (the `policy` function reads its template from there), or clone the new tag
   next to it and use that checkout from now on. Install the new release's distribution as in
   step 2, with `$NEW_RELEASE` where step 2 has `$RELEASE`, and then seal all your keys again with
   `--trust-certificate-file=enclave-client.pem` (step 4):

   ```bash
   NEW_RELEASE=<new release tag>
   git -C ~/web3signer fetch --tags && git -C ~/web3signer checkout "$NEW_RELEASE"
   ```

3. Build the EIF of the same `$NEW_RELEASE` without installing it and allow both PCR0s in the key
   policy ([Switch to a new enclave image](#switch-to-a-new-enclave-image), items 1 and 2).
4. On the instance, stop both services:

   ```bash
   sudo systemctl stop web3signer web3signer-enclave
   ```

5. Keep the old release, so that you can go back: move its distribution aside, and copy its
   configuration, `run-enclave.sh` and units. Switch to a new enclave image, item 1, already kept
   the old EIF as `$EIF.old`:

   ```bash
   sudo mv /opt/web3signer /opt/web3signer.old
   sudo mkdir /opt/web3signer
   sudo install -d -m 0750 /var/backups/web3signer-pre-tls
   sudo cp -p /etc/web3signer/config.yaml /opt/web3signer-enclave/run-enclave.sh \
     /etc/systemd/system/web3signer-enclave.service /etc/systemd/system/web3signer.service \
     /var/backups/web3signer-pre-tls/
   ```

   Install the new release: the distribution into the empty `/opt/web3signer` (step 2, with
   `$NEW_RELEASE`), apply its database migrations, and install the new EIF as `$EIF`. Check out the
   new release's tag on the instance for its deployment files, and install its `run-enclave.sh` and
   units; start nothing yet:

   ```bash
   git clone --depth 1 --branch "$NEW_RELEASE" https://github.com/Consensys/web3signer.git ~/web3signer-new
   cd ~/web3signer-new/deployments/aws-nitro
   sudo install -m 0644 ~/web3signer-enclave-new.eif "$EIF"
   sudo install -m 0755 run-enclave.sh /opt/web3signer-enclave/
   sudo install -m 0644 web3signer-enclave.service web3signer.service /etc/systemd/system/
   sudo systemctl daemon-reload
   ```

   In `/etc/web3signer/config.yaml`, add the `eth2.Xenclave-signer-tls-keystore-file`,
   `eth2.Xenclave-signer-tls-keystore-password-file` and `eth2.Xenclave-signer-bundle-file` lines
   of `config.yaml.example` from `~/web3signer-new/deployments/aws-nitro`. Install the new bundle
   as `$BUNDLE` (step 7, item 2). Once step 8 is done, replace `~/web3signer` with
   `~/web3signer-new`.
6. Start the enclave:

   ```bash
   sudo systemctl start web3signer-enclave
   ```

7. Start Web3Signer, and check that it provisions the enclave and holds all your keys:

   ```bash
   sudo systemctl start web3signer
   sudo -u web3signer $W3S enclave status --address=$ENCLAVE "${ENCLAVE_TLS[@]}" \
     --wait-seconds=60 --min-keys=<number of your keys>
   curl -s http://127.0.0.1:9000/healthcheck | jq '.checks[] | select(.id == "enclave-signer")'
   ```

8. On your machine, allow only the new PCR0
   ([Switch to a new enclave image](#switch-to-a-new-enclave-image), item 4). Then delete
   `/etc/web3signer-enclave` on the instance, which held the old bundle, `/opt/web3signer.old`,
   `/var/backups/web3signer-pre-tls` and `$EIF.old`.

#### To go back

Only before step 8, while the key policy still allows the old PCR0. Stop both services, put back
the old distribution, EIF, `run-enclave.sh`, units and configuration, add `web3signer` to the group
`ne` again, which the old release needs, and start both:

```bash
sudo systemctl stop web3signer web3signer-enclave
sudo rm -rf /opt/web3signer
sudo mv /opt/web3signer.old /opt/web3signer
sudo cp "$EIF.old" "$EIF"
sudo cp -p /var/backups/web3signer-pre-tls/run-enclave.sh /opt/web3signer-enclave/run-enclave.sh
sudo cp -p /var/backups/web3signer-pre-tls/web3signer-enclave.service \
  /var/backups/web3signer-pre-tls/web3signer.service /etc/systemd/system/
sudo cp -p /var/backups/web3signer-pre-tls/config.yaml /etc/web3signer/config.yaml
sudo usermod -aG ne web3signer
sudo systemctl daemon-reload
sudo systemctl start web3signer-enclave web3signer
```

Never roll back the slashing protection database: the old release runs on the database as the new
one left it, with the signing history it recorded.

### Upgrade Web3Signer

Between releases with the same enclave protocol: download and check the new release's distribution
as in step 2, install it into an empty `/opt/web3signer`, apply new database migrations, then
`sudo systemctl restart web3signer`. If Web3Signer then reports
`Signer speaks protocol version <n>, expected <m>`, the release changed how it talks to the
enclave: switch to the same release's enclave image, as above. If it reports
`Unsupported key bundle version`, seal your keys again with the new release, as in step 4.

### Monitor

- `sudo -u web3signer $W3S enclave status --address=$ENCLAVE "${ENCLAVE_TLS[@]}" --min-keys=<number of your keys>`
  exits non-zero when the enclave is unreachable or holds fewer keys. It prints whether a trust
  certificate is installed.
- `/healthcheck` has an `enclave-signer` check
  (`curl -s http://127.0.0.1:9000/healthcheck | jq '.checks[] | select(.id == "enclave-signer")'`).
  Its data has the enclave's `keys`, `boot-id` and `loaded-signers`, and `provisioning`:
  `NOT_PROVISIONED`, `PROVISIONING`, `PROVISIONED` or `FAILED`. After a failure it also has
  `last-error`, the reason with its root cause (for example the system error of a failed
  connection), and `next-attempt`, when Web3Signer tries again at the earliest.
- The check is UP when the last provisioning succeeded, the enclave answers and holds keys, and
  `loaded-signers` is `CURRENT` or `KEYS_ADDED`. It is DOWN otherwise, and `/healthcheck` then
  answers 503: that includes the seconds after every enclave restart. It reports the `error`
  `Signer unavailable` when the enclave does not answer. It asks the enclave for its status over
  Web3Signer's signing connections, which accept only the TLS key of the enclave Web3Signer last
  provisioned. `enclave status` accepts any enclave key, so it can succeed while the check is DOWN,
  for example after an enclave restart that Web3Signer has not provisioned yet.
- `loaded-signers` is `CURRENT` when Web3Signer's signers match the enclave's keys. `KEYS_ADDED`,
  `RESTARTED` or `NOT_LOADED` for more than about 10 s means the enclave is not provisioned or not
  answering: look at `provisioning` and `last-error`.

## Troubleshoot

| Symptom | Likely cause | What to do |
|---|---|---|
| `run-enclave` fails with a memory error (E26, E27) | Not enough memory reserved, or memory fragmented | Raise `memory_mib` in `allocator.yaml`, `sudo systemctl restart nitro-enclaves-allocator`. It works best soon after boot |
| The enclave vanishes from `describe-enclaves` seconds after start | The signer exited | Read its console in a [debug enclave](DESIGN.md#debugging-with-a-debug-enclave) and report the output |
| The enclave restarts by itself while Web3Signer runs | A request ran longer than 30 s (5 min for loading keys), the signer ran out of memory or its accept loop failed: the signer halts, and the unit starts a new enclave | Web3Signer provisions the new one. If it repeats, read the console of a [debug enclave](DESIGN.md#debugging-with-a-debug-enclave) and report the output |
| `run-enclave` fails with E29, "no CPUs are available in the pool" | Another enclave holds the vCPUs, for example one started by hand | `nitro-cli describe-enclaves`, then terminate it as the user that started it |
| `terminate-enclave` fails with E39 | The enclave was started by another user | `sudo -u <user> nitro-cli terminate-enclave --enclave-name <name>` |
| `nitro-cli` fails with a permission error under systemd | `web3signer-enclave.service` lacks `SupplementaryGroups=ne`, or the group `ne` cannot write `/var/log/nitro_enclaves` | Install the unit of the release (step 7), check `ls -ld /var/log/nitro_enclaves`. Do not add `web3signer` to `ne`: Web3Signer must not drive `nitro-cli`. As a fallback run `web3signer-enclave.service` as root |
| `enclave status` cannot connect | The signer is not up yet, wrong CID or port, or the command runs inside a container | `nitro-cli describe-enclaves` shows the CID. Run the tools on the host |
| Web3Signer does not start and names `--Xenclave-signer-bundle-file` or `--Xenclave-signer-tls-keystore-file` | The bundle or the keystore does not read: a wrong path, no read permission for `web3signer`, a bundle that holds no keys or more than the enclave holds, or a keystore without a private key entry and its certificate chain. For a bundle that does not parse, the message names the file and the position of the error, never its content | Check the file and its owner and mode, as in steps 1 and 7 |
| `provisioning` is `FAILED`, with `last-error` and `next-attempt` | The enclave, KMS or a check refused. Web3Signer logs `Provisioning the enclave signer was refused, trying again in <n> s` (or `Querying the enclave signer status was refused, …` when the refusal came at a status request) and waits 30 s, doubling to 5 min | Fix what `last-error` names (rows below); Web3Signer picks it up at `next-attempt` without a restart. `POST /reload` tries at once |
| `The enclave signer does not accept this client certificate` | The enclave holds a trust certificate that does not accept the client certificate in use: another keystore than the one sealed, or an expired certificate. At a status request this shows as `provisioning` `FAILED` with `last-error` and `next-attempt` | Web3Signer reads its keystore only when it starts: configure the keystore whose certificate you sealed, or [replace the certificate](#replace-the-client-certificate), then restart Web3Signer. It recovers by itself, with back-off and without a restart, only when the enclave starts accepting the certificate it already presents, for example after the enclave restarts with a bundle sealed for it |
| `EVIDENCE_FAILED` | The enclave could not obtain an attestation document; the text after the result says why | Run `provision` against a [debug enclave](DESIGN.md#debugging-with-a-debug-enclave) and report its console output |
| `RESOURCE_UNAVAILABLE (another GET_EVIDENCE is running ...)` | Something else asked the enclave for evidence at the same moment: a `provision` of the same enclave, or a process on the instance that is not yours. The enclave answers one evidence request at a time | Web3Signer tries again by itself; run `provision` again. If nothing else of yours provisions this enclave, find out what else on the instance connects to it |
| `The enclave's attestation document does not carry this provisioning's nonce` | What answers at the address is not the enclave answering this request: a wrong CID or port, or a `tcp:` address that reaches somewhere else, handed back evidence made for an earlier request | KMS released no data key; only the key policy checks before it, when enabled, called KMS. Check what `--Xenclave-signer-address` (or `provision`'s `--address`) reaches: `nitro-cli describe-enclaves` shows the enclave's CID |
| `The enclave's TLS key is not the key in its attestation document` | What answers at the address is not the attested enclave: something between the instance and the enclave answered the connection | KMS released no data key. Check what `--Xenclave-signer-address` reaches |
| `Cannot read the attestation document` | The evidence is not an attestation document as AWS specifies it; the message names the byte and, where there is one, the field | Report the message and the enclave's version (`enclave status`) |
| `KMS refused to release the data key to the enclave` | The policy's PCR0 differs from the enclave's (debug mode, or a rebuilt image), its PCR4 names another instance, or a role ARN is wrong | Compare the policy with `nitro-cli describe-enclaves`; `Flags` `DEBUG_MODE` means KMS saw zeros, whatever PCR0 it shows. CloudTrail's `Decrypt` event records what KMS saw in `attestationDocumentEnclaveImageDigest` (base64, not hex) ([reference](https://docs.aws.amazon.com/kms/latest/developerguide/ct-nitro-enclave.html)) |
| Provisioning aborts on the policy check | The instance role can decrypt or re-encrypt the data key without an enclave, or create a grant on the key, or the key is multi-Region | Remove every other statement that allows the instance role `kms:Decrypt`, `kms:ReEncrypt*` or `kms:CreateGrant`. Seal under a single-Region key |
| `UNWRAP_FAILED` | KMS's answer was not in the expected form | Run `provision` with `--Xdump-release-blob=<file>` and report the file |
| `The enclave loaded no key and rejected <n>` | The entries do not match the bundle's data key, for example entries copied in from another bundle. The enclave opens every entry, also those of keys it already holds, so this shows at a `/reload` too, rather than `completed` | Seal the keys again into one bundle |
| `Provisioning incomplete: <l> loaded, <d> duplicates, <r> rejected of <n>` | Some entries did not open or do not match their public key: a damaged bundle. A key the enclave already holds counts as a duplicate only if its entry opens | Seal the keys again, install the bundle and `POST /reload` |
| Signing answers 500 and Web3Signer logs `SIGNING_ROOT_MISMATCH` | Web3Signer and the enclave computed different signing roots | Check the request. If it is correct, report it |
| `TRUST_REJECTED (another trust certificate is installed)` | The enclave already holds a bundle sealed for another certificate. An enclave takes one trust certificate per start | Restart it with Web3Signer stopped, as in [Replace the client certificate](#replace-the-client-certificate), item 3 |
| `TRUST_REJECTED (the trust certificate has expired)` | The certificate the bundle names has expired | [Replace the client certificate](#replace-the-client-certificate) |
| `TRUST_REJECTED (the trust certificate does not accept the client certificate of this connection: …)` | The keystore in use is not the one whose certificate, or whose CA, the bundle names | Use the keystore you sealed for, or seal again for this one |
| `provision` fails with `The enclave would refuse the trust certificate in <bundle> for the client certificate in <keystore>: the trust certificate has expired` | The certificate the bundle names has expired. `provision` checks before the key release | [Replace the client certificate](#replace-the-client-certificate) |
| `provision` fails with `The enclave would refuse the trust certificate in <bundle> for the client certificate in <keystore>: PKIX path …` | The keystore given to `provision` is not the one whose certificate, or whose CA, the bundle names | Give `provision` Web3Signer's keystore, the one you sealed for, or seal again for this one |
| `provision`, `enclave status` or Web3Signer fails with `TLS keystore <file> holds <n> private keys with an X.509 certificate chain (<aliases>)` | The keystore holds more keys than the client's. The enclave does not say which certificate it wants, so the client could present any of them | Keep only the client key: `keytool -delete -alias <alias> -keystore <file>` for each other one |
| `provision`, `enclave status` or Web3Signer fails with `TLS keystore <file>: the client certificate is not valid now (valid … to …)` | The client certificate has expired, or is not valid yet | [Replace the client certificate](#replace-the-client-certificate) |
| Web3Signer logs `provision the enclave first` or `TLS key differs from` | The enclave restarted and Web3Signer has not provisioned it yet | Wait a few seconds; if it lasts, look at `provisioning` and `last-error` in the health check |
| `seal` fails with `The security token included in the request is expired` | The IAM Identity Center session expired | `aws sso login --profile <profile>` |
| Blocks and attestations answer 412, and Web3Signer logs `Signing attempted for disabled validator` | The key left the enclave while Web3Signer ran | Enable it again ([how](#add-or-remove-keys)) |
| Signing answers 503 `Signer unavailable` | The enclave is down, restarting or not provisioned yet. Web3Signer logs `Failed request: <url> (503): Signer unavailable: <cause>` | Wait for the enclave unit and the next provisioning. Web3Signer needs no restart |

## Reference

### `eth2` options

Hidden; `web3signer eth2 Xhelp` lists them. In the configuration file they take the form
`eth2.Xenclave-signer-enabled`, as environment variables `WEB3SIGNER_ETH2_XENCLAVE_SIGNER_ENABLED`.

| Option | Default | Meaning |
|---|---|---|
| `--Xenclave-signer-enabled=<BOOL>` | `false` | Load BLS keys from an enclave signer |
| `--Xenclave-signer-address=<ADDRESS>` | | `vsock:<cid>:<port>` or `tcp:<host>:<port>`. Required with the enclave signer |
| `--Xenclave-signer-max-connections=<INTEGER>` | `32` | Largest number of connections to the enclave signer, opened on demand. One is kept for the health check, so 2 to 63 |
| `--Xenclave-signer-request-timeout-ms=<MILLISECONDS>` | `2000` | How long a request waits for a free connection, and the timeout of each connect, write and read. One request can take several times this |
| `--Xenclave-signer-tls-keystore-file=<FILE>` | | PKCS#12 or JKS keystore with Web3Signer's client certificate, the one the bundle's trust certificate accepts. Required with the enclave signer |
| `--Xenclave-signer-tls-keystore-password-file=<FILE>` | | File whose first line is the keystore's password. Required with the enclave signer |
| `--Xenclave-signer-bundle-file=<FILE>` | | Key bundle written by `web3signer enclave seal`. Web3Signer provisions every new enclave with it, and reads it again on `POST /reload`. Required with the enclave signer |
| `--Xenclave-signer-verify-key-policy=<BOOL>` | `true` for a bundle sealed with AWS KMS | Before each release of the data key, check that the instance role cannot decrypt it without the enclave's evidence. An error with a `dev` bundle, which has no key policy |
| `--Xenclave-signer-dev-master-key-file=<FILE>` | | Master key of a bundle sealed with `--platform=dev`, for tests and local runs only. Required for a `dev` bundle, an error with an AWS KMS one |

### `web3signer enclave` subcommands

`web3signer enclave <subcommand> --help` describes each option.

| Subcommand | Runs | Options |
|---|---|---|
| `seal` | On your machine: encrypts BLS keys into a bundle | `--platform` (`aws-nitro`, default, or `dev`), `--aws-region`, `--aws-kms-key-id`, `--dev-master-key-file`, `--keystores-path` with `--keystores-password-file` or `--keystores-passwords-path`, `--raw-keys-file`, `--trust-certificate-file`, `--output` |
| `status` | On the instance: prints the enclave's protocol version, platform, CPUs, keys, whether a trust certificate is installed, boot id and version; exits non-zero unless it answers and holds `--min-keys` keys | `--address`, `--tls-keystore-file` and `--tls-keystore-password-file` (required), `--wait-seconds` (`0`), `--min-keys` (`0`), `--response-timeout-seconds` (`10`) |
| `provision` | On the instance, for troubleshooting: loads a bundle into the enclave once, as Web3Signer does. Additive | `--address`, `--bundle`, `--tls-keystore-file` and `--tls-keystore-password-file` (required), `--dev-master-key-file`, `--wait-seconds` (`60`), `--verify-key-policy`, `--response-timeout-seconds` (`310`: how long it waits for each `LOAD_KEYS` answer, longer than the enclave's 5 min limit for loading keys; every other answer at most 40 s) |
