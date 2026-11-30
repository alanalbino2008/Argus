# Host Argus for free: Oracle Cloud + Coolify

Run Argus on a free Oracle Cloud VM, managed from Coolify's web dashboard, with automatic HTTPS.
You need a web browser and, ideally, a domain name. No local tools are needed: Oracle's browser-based
Cloud Shell gives you a terminal.

**What you get:** an always-on ARM server (up to 4 CPUs, 24 GB RAM, 200 GB disk on Oracle's Always Free
tier) with a public IP address, running Argus and PostgreSQL behind Coolify's proxy, with
Let's Encrypt certificates.

> Free tiers carry no uptime guarantee. That's fine to launch and for early users. Move to a paid
> server before you promise customers availability.

---

## 1. Create the Oracle Cloud account

1. Sign up at **cloud.oracle.com** (free tier). A card is asked for to verify your identity. Always
   Free resources are not charged.
2. Choose your **home region** carefully: it can't be changed, and free ARM capacity varies by
   region. Pick one near your users.
3. **Recommended:** once the account is active, upgrade it to **Pay As You Go**
   (*Billing → Upgrade*). You still pay nothing while you stay within the Always Free limits, but
   Oracle stops reclaiming VMs it considers idle, and ARM capacity is easier to get. Set a budget
   alert of 1 (*Billing → Budgets*) so you hear about any charge.

## 2. Create the server

*Compute → Instances → Create instance*:

| Setting | Value |
|---|---|
| Image | **Canonical Ubuntu 24.04** |
| Shape | **Ampere → VM.Standard.A1.Flex**, 4 OCPUs, 24 GB memory (all "Always Free eligible") |
| Networking | Create a new virtual cloud network and public subnet; **assign a public IPv4 address** |
| SSH keys | *Generate a key pair for me*, then **download the private key** and keep it safe |
| Boot volume | 100 GB (the free allowance is 200 GB in total) |

If you get "out of capacity", try another availability domain, or fewer OCPUs (2 OCPUs and 12 GB is
plenty for Argus), or try again later.

Note the **public IP address** on the instance page. It stays the same across reboots. To keep it
even if you ever recreate the server, convert it to a reserved IP (*Networking → IP management*).

## 3. Open the firewall (two places)

Oracle has two firewalls, and both must allow traffic.

**a. Cloud firewall:** *Networking → Virtual cloud networks → your VCN → Security → default security
list → Add ingress rules*:

| Port | Source | For |
|---|---|---|
| 80, 443 | `0.0.0.0/0` | Websites and HTTPS certificates |
| 8000, 6001, 6002 | **your own IP** (`<your-ip>/32`) | Coolify's dashboard. Don't open it to everyone |

**b. The server's own firewall:** Oracle's Ubuntu images block everything except SSH. Open a terminal on
the server, either with **Cloud Shell** (the `>_` icon at the top of the console; upload your private
key there) or any SSH client:

```bash
ssh -i <private-key-file> ubuntu@<public-ip>
```

```bash
sudo iptables -I INPUT 6 -p tcp -m multiport --dports 80,443,8000,6001,6002 -m state --state NEW -j ACCEPT
sudo netfilter-persistent save
```

## 4. Install Coolify

Still on the server:

```bash
curl -fsSL https://cdn.coollabs.io/coolify/install.sh | sudo bash
```

When it finishes, open **`http://<public-ip>:8000`** **straight away** and create your admin account.
The first person to open that page becomes the administrator.

## 5. Point a domain at the server

Argus requires HTTPS, and HTTPS needs a domain name:

- **Your own domain** (from about 1–10/year): add an **A record** such as `argus.yourdomain.com` →
  `<public-ip>`.
- **Free:** a subdomain from **DuckDNS** (`yourname.duckdns.org`), pointed at `<public-ip>`.

Wait until the name resolves, for example `ping argus.yourdomain.com` shows your IP.

## 6. Deploy Argus

In Coolify:

1. **Projects → New → Add resource → Docker Compose Empty** (on the server "localhost").
2. Paste the contents of [`deploy/coolify/docker-compose.yml`](../../deploy/coolify/docker-compose.yml)
   from this repository.
3. Open the **argus** service and set its **Domain** to `https://argus.yourdomain.com:8000`. The
   `:8000` is the port *inside* the container; visitors use normal HTTPS on 443.
4. **Environment variables:** set `ARGUS_PUBLIC_URL` = `https://argus.yourdomain.com` (no `:8000`).
   Coolify generates the database password and the encryption key (`SERVICE_PASSWORD_*`) once and
   keeps them.
5. **Deploy.** The `migrate` service prepares the database and exits. Then `argus` starts and turns
   healthy. Coolify gets the HTTPS certificate.

Do **not** add a `ports:` section. Only Coolify's proxy should reach Argus.

## 7. First sign-in

1. In Coolify, open the **argus** service's **Logs**. Find the box that says *"No admin API key existed,
   so one was generated"* and copy the key. It's shown only once.
2. Open `https://argus.yourdomain.com` and sign in with that key.
3. Create your personal admin key (*Settings → API keys*) or set up single sign-on. Sign in with that,
   then **revoke the `bootstrap-admin` key**.
4. Check the configuration. In Coolify, open the argus service's **Terminal** and run:

   ```bash
   argus --preflight
   ```

   It must report no errors. Warnings (no email server, no metrics token) are advice.

## 8. Keep it safe

- **Back up the encryption key:** copy `SERVICE_PASSWORD_64_ENCRYPTION` from Coolify into your password
  manager. Without it, the integration secrets Argus has stored can't be read.
- **Backups:**
  - Turn on Argus's encrypted backups (*Settings → Backups*).
  - In Oracle, schedule **boot volume backups** (*Block storage → Boot volumes → your volume →
    Backups*). The free tier includes a few.
  - Run a restore drill once (see [`docs/PRODUCTION.md`](../PRODUCTION.md)).
- **Updates:**
  - Argus: change the image tag in both `argus` and `migrate` (e.g. `1.128.0` → `1.129.0`), then
    **Redeploy**.
  - The server: `sudo apt update && sudo apt upgrade` now and then, or enable unattended upgrades.
- **Email** (password resets, alerts): set `ARGUS_SMTP_HOST`, `ARGUS_SMTP_USERNAME`,
  `ARGUS_SMTP_PASSWORD` and `ARGUS_SMTP_FROM` in Coolify, then redeploy.

## 9. Good to know

- **Scanning from the cloud:** Argus's *active* modules (website exposure checks, the site crawler,
  TLS and SSH fingerprints) connect to target systems. Oracle, like any host, acts on abuse reports.
  Investigate only what you are authorised to, which Argus asks you to confirm for every scan, and use
  *Passive only* when in doubt.
- **ARM:** Argus images are published for both ARM and Intel/AMD (from 1.128.0), so this same file
  also works on any other server.
- **Moving later:** to move to a paid server, install Coolify there, deploy the same file, and restore
  an Argus backup. Your encryption key must come with it.
