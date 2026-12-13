# Wallet addresses in the person search

Scams, extortion and fraud usually end with a request for payment, often in cryptocurrency. Argus has
followed wallets in investigations for a long time ([34](34-crypto-investigations.md)). From 1.180.0 a wallet
address is also a **known detail of a person**, searched with everything else known about them.

## Adding one

* Type it under **Edit known details**, in *Cryptocurrency addresses* (Bitcoin, Ethereum-style, Litecoin, Tron,
  Monero). The checksum is verified: a mistyped address is refused with a reason, not searched.
* Or tick it among the suggestions. Addresses found in **client evidence** ([174](174-client-evidence.md)), such
  as an email or a chat in which they asked for payment, are suggested like any other detail.

## What the search finds

Each known wallet is searched with the Bitcoin and Ethereum-style wallet sources set up here. **Wallets** (on a
person in the People tab) shows for each one:

| Shown | |
|---|---|
| Balance, received, sent, transactions | From the wallet source, with the first and last transaction dates |
| Exchange or service | A wallet with very many transactions is someone's service, mixing many people's money: its counterparties aren't followed |
| Largest counterparties | Up to 10 addresses it paid or was paid by, with how much each way, and the source's label (an exchange's name, for example) |
| Spent together with it | Addresses used as inputs in the same transaction: most likely the same owner. Each is **suggested as theirs** |
| Sanctions | Whether the address, or one it paid or was paid by, is on a sanctions list |

When a known wallet is first found to be sanctioned, or to have dealt with a sanctioned address, the case gets
a **high-severity alert**. It names neither the person nor the address, because alerts can go to chat and
email. A label like an exchange's name is where a police or legal request can be sent: exchanges know their
customers.

Wallet searches appear in **What has been searched, and what is missing** ([173](173-search-coverage.md)), with
the number of wallet sources set up.

## Limits

A blockchain shows payments, not people. "Spent together" is a strong sign of one owner but not proof:
CoinJoin transactions combine strangers' coins on purpose, and Argus flags them ([34](34-crypto-investigations.md)).
Treat a suggested address like any other suggestion: tick it only when it fits the rest of what is known.
