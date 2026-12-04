# ROOTLINE on chain evidence

What is on chain today, verified against the testnet indexer. Each hash below is a real transaction on Concordium testnet. Transaction links use the CCDScan query format, because the `/transactions/<hash>` path 404s.

Agent Registry: contract 12802, subindex 0, testnet. All four agents are owned by the human wallet account `2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8`.

The fingerprint metadata entry and the RegisterData anchor are different proofs. All four agents have both. An anchor proves the fingerprint is on chain in a finalised transaction. It does not prove the human root sent it: the human wallet cannot send the registerData transaction type over WalletConnect, so the facilitator account `3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2` sent all four anchors. What ties the passport to the human root is the passport signature, verified against the human account keys, not the account that paid the anchor fee.

Settlement gas is paid by the facilitator, not the user.

## Agents

### Procurement, token 1703, passport `rl_14d9c8dee5a14670`

Fingerprint `14d9c8dee5a14670136f5fbd2d84fd7141e29465c679e70e3927845b150bff64`.

1. Agent registration: `b5fdc6b706a33948dc3c82eca14e681adfe661d29797fc099f82362a4c039695`
2. Role metadata, latest set: `52edf1c44882656b7f8b475313eec4f6dd936468c364533ea6765aa8c427194d`. The role was set more than once during the live run; this is the last set in the registry history. CCDScan: https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=52edf1c44882656b7f8b475313eec4f6dd936468c364533ea6765aa8c427194d
3. Fingerprint metadata: `c1fe24af3c847d0e95769d6b921306f227cd54872ac61e8dfcc5f3e1fe818ab1`. CCDScan: https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=c1fe24af3c847d0e95769d6b921306f227cd54872ac61e8dfcc5f3e1fe818ab1
4. RegisterData anchor: `e89473bac9a670875e9ffe94ed386d26fba76d77e7633061043c2c38f64a9e67`, block `e0229410e6825ab171bd3d44b90fe3f9e276688fe947eda307c91356a40812b4`, fee 5.222906 CCD, sent by the facilitator account `3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2`, payload `{"type":"rootline/passport/1","passportId":"rl_14d9c8dee5a14670","passportFingerprint":"14d9c8dee5a14670136f5fbd2d84fd7141e29465c679e70e3927845b150bff64"}`. CCDScan: https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=e89473bac9a670875e9ffe94ed386d26fba76d77e7633061043c2c38f64a9e67

### Research, token 1704, passport `rl_ed39512499a283a6`

Fingerprint `ed39512499a283a6b52d1de0a75207cac433767c2742444d0533aae048219622`.

5. Agent registration: `5a8bed731fd82d00581b3ede93f94622b043a4f14fa01244d552337422a3e9e8`
6. Role metadata: `1c335c118a745532c70ef3deca9b4aab1a6242fde997a384edbb583179dd6fcd`
7. Fingerprint metadata: `177e6ee53da97c4b2e142767e570a267f31462da67c521e19ecc950a9e3fd06a`
8. RegisterData anchor: `f9dbcfb98b434985b008e3151c1b53a7e4f0fda23424713d35feaccccce107a6`, block `7eeef25f7f142364bf920946ed9e1756ae08d18b310e22711205db96be164b5f`, fee 5.1639 CCD, sent by the facilitator account `3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2`, payload `{"type":"rootline/passport/1","passportId":"rl_ed39512499a283a6","passportFingerprint":"ed39512499a283a6b52d1de0a75207cac433767c2742444d0533aae048219622"}`. CCDScan: https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=f9dbcfb98b434985b008e3151c1b53a7e4f0fda23424713d35feaccccce107a6

### Price comparison, token 1705, passport `rl_0f157c3faa5f21c0`

Fingerprint `0f157c3faa5f21c0deeb05f8cf0b11790d426ced9399d1533624c4e674d85a4b`.

9. Agent registration: `3873b2c44ffa56202c85f38f3b0133ecef44b2a8b62349509423d07b2542f300`
10. Role metadata: `eb1596080eb4fda1048f443be38a5bb6b4bb85907ca5f91586b22ecdb8ab8ee1`
11. Fingerprint metadata: `9c8b6ae256ddad722f73c8977dc2d0f2b7399e9cfba4ec775519a090b8792cc0`
12. RegisterData anchor: `d8798cdeb1e39bea4c8dc137e7f6f75b9fd9e32dfe3246d7a2d1a98f75f426de`, block `f493456bcb13e32bfa2752b3cdc3d573db0643e881bd6aa9662bd1a78215126a`, fee 5.1639 CCD, sent by the facilitator account `3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2`, payload `{"type":"rootline/passport/1","passportId":"rl_0f157c3faa5f21c0","passportFingerprint":"0f157c3faa5f21c0deeb05f8cf0b11790d426ced9399d1533624c4e674d85a4b"}`. CCDScan: https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=d8798cdeb1e39bea4c8dc137e7f6f75b9fd9e32dfe3246d7a2d1a98f75f426de

### Research child, token 1754, passport `rl_913459a0e719fcfb`

Delegated live on 2026-12-04 from procurement (token 1703). Fingerprint `913459a0e719fcfb3daaeaea48540b80f77fd7c613f4655ebeaa9c400eaffffc`. All four transactions finalised.

13. Agent registration: `bddd4d3e0f55c8fe7d21a9fe08b24114ff1834ea6b820a3acb2984ea7702330e`. CCDScan: https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=bddd4d3e0f55c8fe7d21a9fe08b24114ff1834ea6b820a3acb2984ea7702330e
14. Role metadata: `49d203c67f91e190f5445c49dd1dbae5cdce8b5d583236e92c8d6875140bc027`. CCDScan: https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=49d203c67f91e190f5445c49dd1dbae5cdce8b5d583236e92c8d6875140bc027
15. Fingerprint metadata: `8fc913ddf8f9de7f4c88364589fe374f29039c237c10cd5e5614c4330d959e47`. CCDScan: https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=8fc913ddf8f9de7f4c88364589fe374f29039c237c10cd5e5614c4330d959e47
16. RegisterData anchor: `54d42acac0466159f373bfdd5c7c0b9290054dc9265ee0049b6eb0ea92679b17`, block `c6492eb9cab97e023ad3721cb5180f5d37dcdcb4ef82c8e276df2c657a4b8f8d`, fee 5.218732 CCD, sent from the facilitator through the new `api/anchor.ts` endpoint, which this anchor proves live, payload `{"type":"rootline/passport/1","passportId":"rl_913459a0e719fcfb","passportFingerprint":"913459a0e719fcfb3daaeaea48540b80f77fd7c613f4655ebeaa9c400eaffffc"}`. CCDScan: https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=54d42acac0466159f373bfdd5c7c0b9290054dc9265ee0049b6eb0ea92679b17

## Payments

17. x402 payment settled, 1 test CCD: `cf07bc909ac62f596de48520cde6375d0d6cd905e582af8ee4fc7f4ef9555910`. Settlement gas paid by the facilitator, not the user: about 5.56 CCD gas. CCDScan: https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=cf07bc909ac62f596de48520cde6375d0d6cd905e582af8ee4fc7f4ef9555910
18. Live merchant payment settled, 1 test CCD, Merchant A ALLOW: `66feea566041fb82b6bf5896b75771b78407613f2ce709dfc284af4b9d2b2558`. The facilitator sponsored 5.375053 CCD gas. Merchant B denied the price comparison agent purchase with ACTION_NOT_PERMITTED and took no payment. CCDScan: https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=66feea566041fb82b6bf5896b75771b78407613f2ce709dfc284af4b9d2b2558

## Agent Cards

Status: SET on chain, badge valid. The registry client code supports minting with an Agent Card URI and a SHA-256 metadata hash: see `src/registry/client.ts` `registerAgent`. The live agents were registered with the agent URI absent, so the hosted badge check first returned `badge_valid:false` for all four tokens (1703 `JyP9X3D6timub2z8EBXhg`, 1704 `JyP9X4JapkGqRADtmDW4F`, 1705 `JyP9X5Q4kmmmFHTkYhrqE`, 1754 `JyP9Y12fQ3DEuQ6wU3Qn1`), with the issue "no agent_uri set on chain, the agent has no card to check". The owner has now set the URI on chain for all four, and the hosted badge check returns `badge_valid:true` for all four, with no issues and all 14 checks true. The live agents carry the Verified by Concordium badge.

The cards are written in ERC-8004 Agent Card format, each carrying the Concordium badge extension and a ROOTLINE passport extension with the passport ID and fingerprint, and hosted at:

- Token 1703, procurement, passport `rl_14d9c8dee5a14670`: https://isaiah-54.github.io/rootline-/agent-cards/1703.json, SHA-256 `1e048b7376c86ac3b2cfa40e8cde64fd3ecc36b1bb73fc6dc058b9e8cc09b37a`
- Token 1704, research, passport `rl_ed39512499a283a6`: https://isaiah-54.github.io/rootline-/agent-cards/1704.json, SHA-256 `3f47e172df5a3766f47d2de0155a452f6b3165134c88c99f7e8b2f3547cade4e`
- Token 1705, price comparison, passport `rl_0f157c3faa5f21c0`: https://isaiah-54.github.io/rootline-/agent-cards/1705.json, SHA-256 `f14fc6838fcb3781ffb34d22566372d1408579232a8c50ccf424262ac7ae675c`
- Token 1754, Research child of 1703, passport `rl_913459a0e719fcfb`: https://isaiah-54.github.io/rootline-/agent-cards/1754.json, SHA-256 `321c3c9e907fe49eabe7a8f606bc10b5a24af89de00e5f149db88c7dd3f9aee0`

The gap was closed with one owner `setAgentURI` transaction per agent (contract 12802, subindex 0, entrypoint `CIS-8004.setAgentURI`, owner only), sent by the owner from the dApp Set Agent Cards panel on 2026-12-05. The parameters are 106 bytes each: `0x08` plus the 8 little-endian token id bytes, `0x01` plus the u32 length and the card URL bytes, `0x01` plus the 32 card hash bytes.

- Token 1703 parameter: `08a706000000000000013b00000068747470733a2f2f6973616961682d35342e6769746875622e696f2f726f6f746c696e652d2f6167656e742d63617264732f313730332e6a736f6e011e048b7376c86ac3b2cfa40e8cde64fd3ecc36b1bb73fc6dc058b9e8cc09b37a`
- Token 1704 parameter: `08a806000000000000013b00000068747470733a2f2f6973616961682d35342e6769746875622e696f2f726f6f746c696e652d2f6167656e742d63617264732f313730342e6a736f6e013f47e172df5a3766f47d2de0155a452f6b3165134c88c99f7e8b2f3547cade4e`
- Token 1705 parameter: `08a906000000000000013b00000068747470733a2f2f6973616961682d35342e6769746875622e696f2f726f6f746c696e652d2f6167656e742d63617264732f313730352e6a736f6e01f14fc6838fcb3781ffb34d22566372d1408579232a8c50ccf424262ac7ae675c`
- Token 1754 parameter: `08da06000000000000013b00000068747470733a2f2f6973616961682d35342e6769746875622e696f2f726f6f746c696e652d2f6167656e742d63617264732f313735342e6a736f6e01321c3c9e907fe49eabe7a8f606bc10b5a24af89de00e5f149db88c7dd3f9aee0`

The 1703 parameter was verified byte-identical to the hosted MCP `build-set-agent-uri` response live; the other three were derived by the same code path and checked independently, and `test/agent-cards.test.ts` locks all four to the card files. Fee per transaction: the transaction allows up to 60,000 energy, at most about 508 CCD at the live testnet rate if every unit were used. The register and metadata steps in the live run cost 14 to 18 CCD each, so a similar cost is expected. The wallet charges only the energy actually used, and the exact cost is known only after the wallet signs. The owner wallet holds about 19,477 test CCD, so the ceiling is affordable either way.

## Agent Card URIs set on chain

All four transactions were sent by the owner from the root wallet on 2026-12-05 and finalised on chain.

19. Token 1703, procurement: `9f7a7127985bde99294b1a451b7033bad541422703931d8329ae801e03894f0b`, fee 18.24 CCD. CCDScan: https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=9f7a7127985bde99294b1a451b7033bad541422703931d8329ae801e03894f0b
20. Token 1704, research: `10151afe2097f8949b00ef88ac9b38ee4a7e28a9f50c557861da93d4d325b59a`, fee 18.21 CCD. CCDScan: https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=10151afe2097f8949b00ef88ac9b38ee4a7e28a9f50c557861da93d4d325b59a
21. Token 1705, price comparison: `028c430f4d8d74c2f4ae67ac42711015b458db5cde1eb22650f692f102ebbaa2`, fee 18.30 CCD. CCDScan: https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=028c430f4d8d74c2f4ae67ac42711015b458db5cde1eb22650f692f102ebbaa2
22. Token 1754, Research child of 1703: `d049e81b55375d411c83c6df1708bb3b4b73124d41876aa3435de9de30b13e60`, fee 18.21 CCD. CCDScan: https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=d049e81b55375d411c83c6df1708bb3b4b73124d41876aa3435de9de30b13e60

Total: 72,958,673 microCCD (72.96 CCD). The hosted badge check now returns `badge_valid:true` for all four tokens, with no issues and all 14 checks true, and `verify-agent-card` returns the on chain URI and hash matching the hosted cards.
