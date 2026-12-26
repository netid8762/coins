# What is the coins repository for?

This repository is the coins database which is used to define parameters for coins compatible with the [Komodo DeFi Framework](https://github.com/KomodoPlatform/komodo-defi-framework/), and listed within the apps below:

<p align="center">
    <a href="https://github.com/KomodoPlatform/komodo-wallet-mobile"><img src="https://user-images.githubusercontent.com/35845239/226103567-6d6872de-b0aa-4b87-9ba6-b692be314861.png" alt="Komodo Wallet Mobile"></a>
    <a href="https://app.atomicdex.io"><img src="https://user-images.githubusercontent.com/35845239/226103583-0c1f1b73-80a0-4123-8a4a-bdc2bccd9594.png" alt="Komodo Wallet Web"></a>
    <a href="https://github.com/KomodoPlatform/komodo-wallet-desktop"><img src="https://user-images.githubusercontent.com/35845239/226103576-a0336fcb-0d8e-47db-bf66-6ec779c35f1c.png" alt="Komodo Wallet Desktop"></a>
</p>

Refer to the [coin listing guide](https://komodoplatform.com/en/docs/komodo-defi-framework/tutorials/listing-a-new-coin/) on the Komodo Developer Documentation website for details about the information required for a successful listing. **To avoid SSL certificate validation issues, it is highly recommended to use [EFF's Certbot](https://certbot.eff.org/) to generate SSL certificates for ElectrumX servers.**

The status of currently listed [ElectrumX](https://electrumx.readthedocs.io/en/latest/) servers is monitored via a public [API](https://electrum-status.dragonhound.info/api/v1/electrums_status) and [Dashboard](https://stats.kmd.io/atomicdex/electrum_status/). Discord status alerts are available in the [AtomicDEX Electrum Status channel](https://discord.gg/rTkjADfnjt) (please contact smk to register and recieve pings when your servers have an issue).

**Note:** _Where ElectrumX or other infrastructure servers are maintained by third party service providers, contact details for service alerts must be provided. It is also recommended to set up monitoring via [Zabbix](https://www.zabbix.com/) and/or [https://1209k.com/bitcoin-eye/ele.php](https://1209k.com/bitcoin-eye/ele.php)_



## Currently supported coins & protocols

AtomicDEX is a true non-custodial, cross-chain, cross-protocol Decentralized Exchange (DEX), allowing for trades between coins and tokens across many platforms and ecosystems, including:

- [UTXO](https://utxo-alliance.org/) based (e.g. [KMD](https://komodoplatform.com/), [BTC](https://www.bitcoin.com/), [LTC](https://litecoin.com/en/), [DASH](https://www.dash.org/), [DOGE](https://dogecoin.com/) & [DGB](https://digibyte.org/en-us/))
- [Binance Smart Chain](https://www.binance.com/en/blog/ecosystem/introducing-bnb-chain-the-evolution-of-binance-smart-chain-421499824684903436) & BEP20 tokens
- [Harmony](https://github.com/harmony-one/HRC) & HRC20 tokens
- [Ethereum](https://ethereum.org/en/) & ERC20 tokens
- [KuCoin](https://www.kucoin.com/) & KRC20 tokens
- [Polygon](https://polygon.technology/) & PLG20 tokens
- [Avalanche](https://www.avax.com/) & AVX20 tokens
- [Heco Chain](https://www.hecochain.com/en-us/) & HCO20 tokens
- [Moonriver](https://moonbeam.network/networks/moonriver/) & MVR20 tokens
- [QTUM](https://www.qtum.org/) & QRC20 tokens
- "ZHTLC" coins (e.g. [ARRR](https://pirate.black/) & ZOMBIE)
- [COSMOS](https://cosmos.network/) / [Tendermint](https://tendermint.com/)
- [SmartBCH](https://smartbch.org/)
- [ERC721 / ERC1155 NFTs](https://github.com/KomodoPlatform/komodo-defi-framework/issues/900)

## Future coins & protocols

- [Emercoin](https://github.com/KomodoPlatform/komodo-defi-framework/issues/1700)
- [TRON & TRC20 tokens](https://github.com/KomodoPlatform/komodo-defi-framework/issues/1542)
- [TON](https://github.com/KomodoPlatform/komodo-defi-framework/issues/1531)
- [Liquid](https://github.com/KomodoPlatform/komodo-defi-framework/issues/1267)
- [Dash Instasend](https://github.com/KomodoPlatform/komodo-defi-framework/issues/1136)
- [OmniLayer](https://github.com/KomodoPlatform/komodo-defi-framework/issues/1087)
- [Lightning network](https://github.com/KomodoPlatform/komodo-defi-framework/issues/1045)
- [Hedera Hashgraph](https://github.com/KomodoPlatform/komodo-defi-framework/issues/979)
- [XMR](https://github.com/KomodoPlatform/komodo-defi-framework/issues/956)
- [Zano](https://github.com/KomodoPlatform/komodo-defi-framework/issues/942)
- [SysCoin Tokens](https://github.com/KomodoPlatform/komodo-defi-framework/issues/938)
- [XTZ](https://github.com/KomodoPlatform/komodo-defi-framework/issues/632)
- [SIA](https://github.com/KomodoPlatform/komodo-defi-framework/pull/2221)

## Seed Nodes

The `seed-nodes.json` file contains a list of seed nodes used by the Komodo DeFi Framework. Each seed node entry includes the node name, host address (domain name or IP address), and contact information.

### Validating Seed Nodes

A Python validation script is provided to ensure the `seed-nodes.json` file conforms to the defined JSON schema:

#### Installation

Install the required dependencies:

```bash
cd utils
pip install -r requirements.txt
```

#### Usage

```bash
# Validate using default paths (seed-nodes.json and utils/seed_nodes_schema.json)
python3 utils/validate_seed_nodes.py

# Validate with custom file paths
python3 utils/validate_seed_nodes.py path/to/seed-nodes.json path/to/schema.json
```

## Electrum server key pin (`spki_sha256`)

An entry in `electrums/<COIN>` can carry the optional key `spki_sha256`. It pins the public key of the server's TLS certificate, so a wallet only accepts that server when it presents this key.

- Value: a string, or a list of 1 to 4 strings (for example the current key and the next one during a key change). Each string is the SHA-256 of the DER SubjectPublicKeyInfo of the certificate: 64 hexadecimal digits, upper or lower case. Colons are allowed and ignored.
- The key belongs to the SSL endpoint: the entry must have `"protocol": "SSL"`. The generated configuration keeps `spki_sha256` only on entries with protocol `SSL` and removes it from the TCP and WSS entries made from the same source entry, because KDF Reloaded removes a TCP server that carries a pin, and a browser build removes any server that carries one. Daemons without pin support ignore the key. The value is written in lower case without colons.
- `utils/generate_app_configs.py` stops with an error that names the file and the server when a value is malformed or the entry has no `"protocol": "SSL"`.
- The electrum scan compares the pin with the key the server presents and records `spki_match` for that server in `utils/electrum_scan_report.json`; a mismatch is also logged.

```json
{
    "url": "electrum.example.com:50002",
    "protocol": "SSL",
    "ws_url": "electrum.example.com:50004",
    "spki_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
}
```

To print the value for a server, run the following and use the 64 hexadecimal digits after `= ` in its output (`SHA2-256(stdin)= ...` with OpenSSL 3):

```bash
openssl s_client -connect HOST:PORT -servername HOST </dev/null 2>/dev/null | openssl x509 -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256 -hex
```
