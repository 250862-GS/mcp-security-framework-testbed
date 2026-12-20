# Building the VM

Follow this once. It takes about an hour, most of which is Ubuntu
installing itself while you do something else.

The isolation matters for two reasons. It keeps the experiment reproducible,
because you can roll back to a known state between runs. And it is your
ethics answer: nothing in this project can reach the university network or
the internet, because there is no route out.

---

## Which virtualiser

| Your laptop | Use |
|---|---|
| Windows (any) | VirtualBox 7.x |
| Mac with Intel processor | VirtualBox 7.x |
| Mac with Apple Silicon (M1–M4) | **UTM** — VirtualBox is unreliable on ARM |

Check your Mac: menu  → About This Mac. If it says "Apple M…", use UTM.

Both are free. Everything after step 2 is identical.

---

## 1. Install the virtualiser

- VirtualBox: https://www.virtualbox.org/wiki/Downloads — "platform package"
  for your host.
- UTM: https://mac.getutm.app — the free download from the site, not the
  paid App Store build.

## 2. Download Ubuntu

**Ubuntu 24.04 LTS Desktop**, from https://ubuntu.com/download/desktop

On Apple Silicon you need the ARM64 build instead:
https://ubuntu.com/download/server/arm — the installer offers a desktop
option during setup.

The file is about 6 GB. Start it now.

## 3. Create the machine

| Setting | Value |
|---|---|
| Type | Linux / Ubuntu (64-bit) |
| Memory | 4096 MB |
| Processors | 2 |
| Disk | 40 GB, dynamically allocated |
| **Network** | **leave it on NAT for now** |

Install Ubuntu from the ISO. Choose the minimal installation. Create your
user, and write the password down somewhere — you will need it for every
`sudo`.

## 4. Install the software, while the network still works

Open a terminal inside the VM:

    sudo apt update && sudo apt upgrade -y
    sudo apt install -y python3 python3-pip python3-venv git curl

    # Docker, from Docker's own repository rather than Ubuntu's
    curl -fsSL https://get.docker.com | sudo sh
    sudo usermod -aG docker $USER

Log out and back in so the docker group takes effect, then check:

    python3 --version      # expect 3.12.x
    docker run hello-world

## 5. Install the testbed

Copy the `mcp-testbed` folder into the VM — a shared folder, a USB image, or
`git clone` if you put it in a private repository.

    cd ~/mcp-testbed
    python3 -m venv .venv
    source .venv/bin/activate
    pip install -r requirements.txt
    python3 run_all.py

You should see the ground-truth table and the framework scores.

## 6. Cut the network

**Only after step 5 passes.** This is the step that makes it a sealed room.

- VirtualBox: Settings → Network → Adapter 1 → either untick *Enable Network
  Adapter*, or set *Attached to:* **Internal Network**.
- UTM: Settings → Network → Network Mode → **Host Only**, or remove the
  network device.

Then confirm from inside the VM that there is genuinely no way out:

    ping -c 2 8.8.8.8        # must fail
    curl -m 5 https://ubuntu.com   # must fail

Run `python3 run_all.py` once more. It must still pass — the testbed never
needs the network, and if it does, something is wrong.

## 7. Snapshot

- VirtualBox: Machine → Take Snapshot → name it `clean-sealed`.
- UTM: right-click the VM → Edit → Snapshots, or clone the VM.

**Roll back to this snapshot between experimental runs.** That is what makes
results reproducible rather than merely repeated.

---

## When you need to install something later

Roll forward: re-enable the adapter, install, run the tests, cut the network
again, take a new snapshot with a new name. Never install anything while
scenarios are running, and never keep a snapshot that had the network up
during a scored run.

---

## What to write in the ethics form

- No human participants, no personal data, no survey, no interviews.
- No live, production or third-party systems are touched.
- All software runs inside an isolated virtual machine with no network route
  to the university network or the internet, verified by test.
- No exploit code is written or used. Each scenario reproduces a weakness
  already documented in a public advisory, and demonstrates it by moving a
  harmless unique string between two components inside the VM.
- No vulnerability is disclosed that is not already public.

This should put you on the low-risk route. Submit it early anyway.
