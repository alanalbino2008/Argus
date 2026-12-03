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

1. In Coolify, set **`ARGUS_OWNER_EMAIL`** to your email and redeploy.
2. In Coolify, open the **argus** service's **Logs**. Find the box that says *"No admin API key existed,
   so one was generated"* and copy the key. It's shown only once. (Already made your own admin key? Use
   that one.)
3. Open `https://argus.yourdomain.com/?setup` (with `?setup`: the sign-in page doesn't link to it). Enter your name, your
   email, a password (at least 12 characters) and the admin key. The key proves you control the server;
   you need it only this once.
4. Scan the QR code with an authenticator app (Google Authenticator, Microsoft Authenticator, Authy,
   1Password), type its 6-digit code, and **save the ten recovery codes**.

From then on you sign in with your email, your password and a code from the app. The owner console is in
the account menu (your name, top right) and needs no second sign-in. Keep the admin key in your password
manager for automation only; browsers no longer sign in with it.

### Everything else is in the owner console

The compose file only holds what the server needs to start (database, address, encryption key, your
email). Everything else is set in the **owner console** (your name, top right → Owner console):
email (SMTP), who can sign up, Continue with Google / Microsoft, Stripe and plans, prices, the home
page, and every data source's API key. Changes apply at once, without a redeploy.

Is it safe? Secrets saved there are encrypted with the server's encryption key (kept by Coolify, not
in the database), are never shown again (only their last four characters), and saving any setting
needs a fresh authenticator code. Each change is in the audit log. Back up the encryption key: without
it, saved secrets can't be read (Argus then falls back to environment variables).

Upgrading from 1.132 or earlier and had set any of those in Coolify's environment variables? Enter
them in the owner console, then remove them from Coolify. Until you do, add them back to the compose
file's `environment:` list, or they stop reaching Argus.

### The public home page

With sign-up open (or plans charged), visitors who aren't signed in see a home page at your domain:
what Argus does, how it works, prices, Sign in and Get started. Signed-in people go straight to the
app. Turn it off, or change its headline, in **owner console → Accounts and trials**.

Lost your phone and your recovery codes? In Coolify's **Terminal** for the argus service:

```bash
argus --reset-authenticator you@example.com
```

The next sign-in asks you to set up the authenticator again.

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
  - Argus: change the image tag in both `argus` and `migrate` (e.g. `1.130.0` → `1.131.0`), then
    **Redeploy**.
  - The server: `sudo apt update && sudo apt upgrade` now and then, or enable unattended upgrades.
- **Email** (sign-in codes, password resets, alerts, customer emails): owner console → **Email**: the
  mail server, username, password and sender, and your support address. No redeploy.
- **Data sources:** owner console → **Data sources**: each source's API key, the breach, dark-web and
  paste providers, the SEC EDGAR contact and the evidence timestamp authority. No redeploy.

## Continue with Google and Microsoft (optional)

The sign-in page can show **Continue with Google** and **Continue with Microsoft**. They sign people in to
their Argus account; the authenticator code is still asked for afterwards. You can set them in the
**owner console → Accounts and trials** (no redeploy).

### Google

1. Go to **console.cloud.google.com** and create a project.
2. **APIs & Services → OAuth consent screen**: choose **External**, app name `Argus`, your email.
   While the app is in *Testing*, add the Google accounts that may sign in under **Test users**;
   **Publish** it to let anyone in.
3. **APIs & Services → Credentials → Create credentials → OAuth client ID**:
   - **Web application**;
   - **Authorized redirect URIs**: `https://<your-domain>/auth/google/callback`.
4. Copy the **Client ID** and **Client secret** into the owner console.

### Microsoft (personal, work and school accounts)

1. Go to **entra.microsoft.com → Applications → App registrations → New registration**.
2. **Supported account types**: *Accounts in any organizational directory and personal Microsoft
   accounts*. **Redirect URI**: platform **Web**, `https://<your-domain>/auth/microsoft/callback`.
3. Copy the **Application (client) ID**. Under **Certificates & secrets → New client secret**, copy the
   secret's **Value** (not its ID). Secrets expire: note the date.
4. Optional, for work and school accounts: **Token configuration → Add optional claim → ID →
   `email` and `xms_edov`**. Without `xms_edov`, Argus can't trust a work account's email and confirms
   it with an emailed code instead (needs email set up).
5. Put both into the owner console (or `ARGUS_MICROSOFT_CLIENT_ID` and `ARGUS_MICROSOFT_CLIENT_SECRET`).

### Who gets in

- **You:** sign in with your password once, then **Settings → Your account → Link Google** (or
  Microsoft). A Google account with the same, verified email links by itself.
- **Others:** with **Anyone can create an Argus account** on, their first Continue with Google or
  Microsoft creates their account and workspace. Off: only accounts that already exist can use the
  buttons.

The organisation-wide single sign-on (`ARGUS_OIDC_*`, for a company's identity provider with groups and
roles) still works as before, separately: see [`docs/explained/13-single-sign-on.md`](../explained/13-single-sign-on.md).

## Charge for Argus: plans and Stripe (optional)

With this on, everyone who signs up gives their details (a person, or a business with its name and
address), then chooses a plan for their workspace: a free trial, or Personal, Professional or Business
paid through Stripe. Your own account and workspaces are never charged.

1. **Prices.** Owner console → **Plans**: the "Price a month" column is what the plan pages show
   (placeholders: Personal 19, Professional 49, Business 29 per person). Set the currency in the
   owner console's Payments section (e.g. `GBP`).
2. **Stripe** ([dashboard.stripe.com](https://dashboard.stripe.com), start in test mode):
   - Product catalogue → add a product per plan, each with a **recurring monthly** price. Make
     Business's price **per unit** (one unit per person). Copy each price id (`price_...`).
   - Developers → Webhooks → add endpoint `https://<your domain>/api/billing/webhook` with the events
     `checkout.session.completed`, `customer.subscription.created`, `customer.subscription.updated`,
     `customer.subscription.deleted`, `charge.refunded`, `charge.dispute.created`. Copy its signing
     secret (`whsec_...`).
   - Settings → Billing → Customer portal: turn it on, and allow changing quantity (seats) and plan.
3. **Owner console → Payments (Stripe):** paste the secret key, the webhook signing secret and the
   three price ids, then turn on **Charge for Argus on this server**. It applies at once.

What each plan allows: Personal is one person with investigations, cases, evidence and reports;
Professional adds monitoring and watches, branded reports and playbooks; Business adds a team, paid
per person: the business chooses how many people when it pays, and can add or remove people any time
in Settings → Plan and billing (added people are charged for the rest of the month, removed ones
credited). Changing plan changes the same subscription; nobody is billed twice. Without a plan a workspace can be read but nothing new started; when a plan ends it is
read-only, but people can always export and delete their data. Plans without a Stripe price show as
not on sale, so you can start with the free trial only.

## Free domains and HTTPS certificates

Let's Encrypt issues at most **50 certificates a week per registered domain**. Shared free domains, such
as the many on FreeDNS, are used by thousands of people, so they often hit that limit. Coolify's proxy
log then shows `rateLimited :: too many certificates (50) already issued`, and browsers warn about the
certificate.

**DuckDNS** does not have this problem: every `yourname.duckdns.org` counts as its own domain, so the
limit is never shared. The longer-term answer is a domain of your own, which costs a few pounds a year.

## 9. Good to know

- **Scanning from the cloud:** Argus's *active* modules (website exposure checks, the site crawler,
  TLS and SSH fingerprints) connect to target systems. Oracle, like any host, acts on abuse reports.
  Investigate only what you are authorised to, which Argus asks you to confirm for every scan, and use
  *Passive only* when in doubt.
- **ARM:** Argus images are published for both ARM and Intel/AMD (from 1.128.0), so this same file
  also works on any other server.
- **Moving later:** to move to a paid server, install Coolify there, deploy the same file, and restore
  an Argus backup. Your encryption key must come with it.
