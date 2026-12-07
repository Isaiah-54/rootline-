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

## Revocation experiment

On 5 Dec 2026 a disposable branch was revoked live on testnet to prove that revoking an ancestor invalidates the whole branch. The branch is three agents owned by the same human root: parent token 1780, research child 1781, price child 1782. The four demo agents (1703, 1704, 1705, 1754) were never touched. The experiment was run from the revocation panel in the live run dApp, and the revocation itself was anchored by the facilitator through the `api/revoke.ts` endpoint, which this experiment proves live.

### Revocation parent, token 1780, passport `rl_8c060ba2ba6ded33`

Fingerprint `8c060ba2ba6ded330868ce182c8987be8c65adf125ae9d285069cca126bcb944`.

23. Agent registration: `460c03b6437a41a495ec243dcb8e91128f325a91dd77e01896c7bad87f6c4c8b`, fee 23.144698 CCD, sent by the human root. CCDScan: https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=460c03b6437a41a495ec243dcb8e91128f325a91dd77e01896c7bad87f6c4c8b
24. Role metadata: `a2b5062d25549d27845599d5eac4e09a887e620f383ab833261d7e01d7b41989`. CCDScan: https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=a2b5062d25549d27845599d5eac4e09a887e620f383ab833261d7e01d7b41989
25. Fingerprint metadata: `304ab3f2600aea930916e11e39494e29adfbf4e34ff7b551ab63bfc74ae0c249`. CCDScan: https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=304ab3f2600aea930916e11e39494e29adfbf4e34ff7b551ab63bfc74ae0c249
26. RegisterData anchor: `01cc9cf98d36ea69feea2c1d00b7ed621f21072b084b3c038225acf119304ef5`, fee 6.615257 CCD, sent by the facilitator account, payload `{"type":"rootline/passport/1","passportId":"rl_8c060ba2ba6ded33","passportFingerprint":"8c060ba2ba6ded330868ce182c8987be8c65adf125ae9d285069cca126bcb944"}`. CCDScan: https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=01cc9cf98d36ea69feea2c1d00b7ed621f21072b084b3c038225acf119304ef5

### Revocation research child, token 1781, passport `rl_cac09bf74f80e5c4`

Fingerprint `cac09bf74f80e5c4730b81394857816759817ff726c389ab5c219d883e6bc9e2`.

27. Agent registration: `92900c06f798e6c8224e19e0f199e21724874721a21a88098d22de915528c853`, fee 23.144698 CCD, sent by the human root. CCDScan: https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=92900c06f798e6c8224e19e0f199e21724874721a21a88098d22de915528c853
28. Role metadata: `a11fad3b8679429eef6369df1b107437ae77039b4fa490722d1ac267916912e2`. CCDScan: https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=a11fad3b8679429eef6369df1b107437ae77039b4fa490722d1ac267916912e2
29. Fingerprint metadata: `220f480e7dff3a257785237c9e3ab3635e084199d54bc959f8f620fceddaedbf`. CCDScan: https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=220f480e7dff3a257785237c9e3ab3635e084199d54bc959f8f620fceddaedbf
30. RegisterData anchor: `4c53e64b67bfce53f401e4fe7b57aaaffe63ed6ee59fd0320a69c9e1f258e9ed`, fee 6.615257 CCD, sent by the facilitator account, payload `{"type":"rootline/passport/1","passportId":"rl_cac09bf74f80e5c4","passportFingerprint":"cac09bf74f80e5c4730b81394857816759817ff726c389ab5c219d883e6bc9e2"}`. CCDScan: https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=4c53e64b67bfce53f401e4fe7b57aaaffe63ed6ee59fd0320a69c9e1f258e9ed

### Revocation price child, token 1782, passport `rl_2d3705e285f24b33`

Fingerprint `2d3705e285f24b33594770d79bdeee02630ae42e584100601e6f2da478e5cc64`.

31. Agent registration: `975bd0bbd9f69d5a76d57c0829f0e5316057b7608b17752225ca7f43439150cb`, fee 23.144698 CCD, sent by the human root. CCDScan: https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=975bd0bbd9f69d5a76d57c0829f0e5316057b7608b17752225ca7f43439150cb
32. Role metadata: `e4d32c25b4b640ec5952bc31a068695d6abdf7cfbf0f697666217297529f4222`. CCDScan: https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=e4d32c25b4b640ec5952bc31a068695d6abdf7cfbf0f697666217297529f4222
33. Fingerprint metadata: `a3039742453b81c71d2a943ac4fff4a369f7eb53895a45fc194f4f6fda86be79`. CCDScan: https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=a3039742453b81c71d2a943ac4fff4a369f7eb53895a45fc194f4f6fda86be79
34. RegisterData anchor: `2c60e3a8ac3561837b7c9d1d330cb016514a4a5aed42ef8ac7ea570bedfb8196`, fee 6.615257 CCD, sent by the facilitator account, payload `{"type":"rootline/passport/1","passportId":"rl_2d3705e285f24b33","passportFingerprint":"2d3705e285f24b33594770d79bdeee02630ae42e584100601e6f2da478e5cc64"}`. CCDScan: https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=2c60e3a8ac3561837b7c9d1d330cb016514a4a5aed42ef8ac7ea570bedfb8196

### The revocation

35. Revocation of the parent, RegisterData: `59dfcb23f82784669884ea56a567981dbb948d57dc3070dbe074f450f245094f`, fee 7.481236 CCD, sent by the facilitator account, payload 234 bytes: `{"type":"rootline/revoke/1","passportFingerprint":"8c060ba2ba6ded330868ce182c8987be8c65adf125ae9d285069cca126bcb944","revokedBy":"2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8","reason":"Revocation experiment: disposable branch"}`. CCDScan: https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=59dfcb23f82784669884ea56a567981dbb948d57dc3070dbe074f450f245094f

The payload carries no revocation time: the anchor transaction block time is the revocation time, and the verifier reads revocation freshness from a finalised block snapshot, not from a timestamp in the payload. The first revoke attempt failed with a 502 because the payload was 273 bytes, over the 256 byte RegisterData limit; the fix (commit `5536cfc3`) dropped the timestamp from the payload and capped the reason at 62 characters, and the retry landed at 234 bytes.

Both children verified ALLOW on READ_DATA before the revocation, and both verified DENY REVOKED_ANCESTOR on READ_DATA after it, checked by the revocation panel against the public verifier on 5 Dec 2026. Revoking the parent invalidated the whole branch: neither child can be used afterwards, even though neither child was revoked itself.

The facilitator spent 33.51 of 40 CCD on 5 Dec 2026. The daily cap was raised to 40 CCD for the experiment, from 25 CCD.

Footnote: an earlier run of the experiment registered tokens 1778 and 1779, about 23.14 CCD each, then abandoned them with no metadata or passports when the run started fresh. They are orphan registrations with no passports and no anchors, and they play no part in the experiment above.

## Verified by Concordium badge enforcement

On 5 Dec 2026 the verifier started enforcing the Verified by Concordium badge for every hop in a passport chain (engine step 4f, `ARCHITECTURE.md` §4.4 and §6.2). The badge is the registry token address, derived as `encodeTokenAddress(12802, 0, tokenId)` and checked live against the hosted registry MCP at `GET https://agent-registry-mcp.concordium.com/v1/check-badge/<badge>?network=testnet`. The check returns `badge_valid`, the on chain status, the Agent Card URL, the card SHA-256, and the failing checks with issues. The badge is the agent's CIS-8004 token address in the registry `<12802,0>`. CIS-8, the separate External Key Registry at testnet `<12801,0>`, is not used by ROOTLINE today. Terminology corrected 7 Dec 2026; earlier text called this the CIS-8 badge, the mechanism is unchanged.

36. Live badge checks, re-verified 5 Dec 2026 ~18:52 WAT against the hosted MCP:
- Token 1703, badge `JyP9X3D6timub2z8EBXhg`: `badge_valid: true`, on chain status Active, card `https://isaiah-54.github.io/rootline-/agent-cards/1703.json`, no issues. The same holds for 1704 (`JyP9X4JapkGqRADtmDW4F`), 1705 (`JyP9X5Q4kmmmFHTkYhrqE`) and 1754 (`JyP9Y12fQ3DEuQ6wU3Qn1`), all `badge_valid: true`.
- Token 182, badge `JyP9XKbqZyyHsAne9GgbT`, a real revoked agent with a card: `badge_valid: false`, on chain status Revoked, issues "agent is not Active on chain" and a card fetch failure. This is the real invalid case the verifier denies with `BADGE_INVALID`.
- Token 1780, badge `JyP9YVVBciBNUeHJ1d21z`, the revocation experiment parent: `badge_valid: false`, on chain status Active, `agent_uri: null`, issue "no agent_uri set on chain — the agent has no card to check". The verifier classifies this as badge `none`, not invalid: an agent with no card has no badge to enforce, and the passport chain decides alone. That is what keeps the experiment proofs intact: both children verified ALLOW before the revocation and DENY REVOKED_ANCESTOR after it, and the badge step runs after revocation, so a revoked passport still denies on revocation first.

Live verifier calls against the public endpoint on 5 Dec 2026 ~18:51 WAT, passports from `app/live-passports.json`: token 1703 READ_DATA returned ALLOW, and token 1754 READ_DATA returned ALLOW with the two hop chain (1754 under 1703, narrowed "maxDepth 3 -> 2"). Both ran against the deployment live at that time, before the badge enforcement code was deployed; the badge path itself is proven at engine level by the unit tests (`test/verifier.test.ts`, `test/verify-authority.test.ts`, `test/client.test.ts`) and by the live MCP responses above. After the enforcement code is pushed and Vercel redeploys, the same two calls must be re-run to confirm the deployed verifier still allows with valid badges. A live `BADGE_INVALID` through the public endpoint is not achievable with any real agent: a forged chain for token 182 would deny on signature or root first, and the four demo badges are all valid. The invalid path is proven at engine level and by the live token 182 check.

What the badge check does not do: it proves the registry entry is Active and the card hash matches. It does not prove the caller holds the Agent Card's `agentWallet` key. A fresh signed challenge against that key is the next hardening step, listed in `ARCHITECTURE.md` §13, not built in v1.

## Contract wallet live proof

On 6 Dec 2026 the enforced spending control was proven live on a disposable test branch, driven by `scripts/contract-wallet-test-branch.ts`. A fresh contract instance was deployed by the facilitator account, a fresh test agent (token 1825, passport `rl_3be2f9e9ab2671b8`) was registered by the facilitator, and the contract was funded with 15 CCD by the facilitator. The test branch is rooted at the facilitator account, not the human root: the human seed never leaves Isaiah's phone. Test amounts are scaled 10x down from the design (budget 10 CCD). The four live demo agents (1703/1704/1705/1754) were never touched: their funds and keys never moved.

- Module deployed: `1d9154722270e3160b8664ef9271216cf980e30652f3ea562fb27b35735f7b3b`, transaction `0bd104eb516e875fccbbc38897a55d75a1b52b2ef5b1389ea87b02b56d85d147`, finalised, success, fee 493.311570 CCD. The first deploy attempt the same day (transaction `43b5dcca0f67835a03ba5714d66331deaf683ef849e52d7f3d3d0c2ef21a5038`, fee 762.800102 CCD) was rejected by the node, "Typechecking of module failed": the plain `cargo build` wasm contained a start section, which the node's validator rejects unconditionally. The fix was a `cargo-concordium` build (no-std, nightly), which the node validated before the retry. Full diagnosis in `docs/contract-wallet-diagnosis.md`.
- Contract initialised: `<13266,0>`, transaction `4320063e6ae216fc3b8094d4e387206b474aa52282c1d78fdbb404efda2103cd`, fee 13.096427 CCD, funded with 15 CCD on the init.
- Test agent registered: token 1825, register transaction `9b9b55dcbfa269c5c83fb9fab0ef358c1536d9c020f07b31d35ab31471327476`, fee 22.995257 CCD; role metadata `df579e604f59b7dc2a3ef6f900f56fd53d91ea4bcebc7d88c78120bd31d4e4ad`; fingerprint metadata `5075e51d9a058752da516e4331314e907f14ecbc510e471faf52b0d2b8e3b154`; anchor `f0aea9611fab207787a298679f2b5af7a8d9af76d679ceafed74244c7d298808`. Budget set by transaction `121416e2f7e8dc81a99fe3096cdc47fe7c7d4410349f3912299a70443ee39bb5`: total 10 CCD, per transaction maximum 10 CCD, daily limit 10 CCD.
- 19 of 19 tests passed on chain. Full per-test record, with every transaction hash, in `docs/contract-wallet-test-branch.json` (machine readable) and `app/contract-wallet.json` (dashboard record).
  - Acceptance 1, spend 2 allowed and settled: reserve `d6d1b6991d9f27efd3610038ff39a347519d9d5361747684a339b5605b9fce08`, settle `ccc208bde8a5fc3406da5bc9c7e8e89ad1e41781a501fb41109b79dfac01e1f0`. Budget after: spent 2 CCD, remaining 8 CCD.
  - Acceptance 2, spend 9 over the 8 remaining rejected: reserve `3d7abc83ec19f9e326951b44d4767705abb1ef3e1e162ccf715181b95e4d37f5`, contract error -13 (ExceedsBudget).
  - Acceptance 2b, spend 12 over the 10 per transaction maximum rejected: reserve `b8803fcf94bdfba7621e1625b831859e6bd36267992c025201be30c6761d78db`, contract error -12 (ExceedsPerTxMax). The verifier also denies 12 CCD before signing, which is correct defence in depth; this test signs directly with the test verifier key to prove the contract enforces the limit on its own.
  - Pause: reserve while paused rejected, error -2 (Paused); reserve after unpause succeeded.
  - Acceptance 3, race: two 7 CCD reservations against 8 CCD remaining, exactly one succeeded. Winner settled `11bcc8cfebfbf2072356c2e6392abac0119413a27630c500ff1b20ca90787225`; spent 9 CCD after. The two reserves are submitted sequentially, not concurrently: the node rejects a transaction whose nonce is ahead of the account's next nonce, and the second reserve was refused while the first was still unfinalised. The atomicity is still proven: the second fails because the first already holds 7 CCD.
  - Acceptance 5, release frees budget: reserve, release, then a second reserve of the same 1 CCD succeeded.
  - Key rotation: propose `7e046d9b564046fd3a6047a040407640be579858b6582679f87815e2e8c459c7`; confirm before the 60-second delay rejected, error -23 (RotationDelayNotElapsed); confirm after the delay `2047abd28557ba8342126585739bfc1690fa6bae56bf6e53930ec29cdcd6c7a5` succeeded; an authorisation signed by the old key was then rejected, error -7 (BadSignature); an authorisation signed by the new key reserved and settled the last 1 CCD `567f753d13a696b48adc0f02332cc99bb931dc0b7a274888d5a765cfdb239626`, spent 10 CCD, remaining 0 CCD.
  - Direct-call bypass tests, eight, all rejected on chain: zero signature -7; tampered amount (signed 1 CCD, changed to 200 CCD) -7; expired authorisation -8 (Expired); replayed nonce -9 (NonceReused); wrong key -7; settle a nonexistent reservation -16; setBudget from a non owner (the payer account) -1 (NotOwner); duplicate settlement of the already-settled reservation 0 -17.
  - Acceptance 4, revoked agent: revoke `8cdbc964519836bc3cea8f7f81169e87bc1dc8ccff99496ef1b183897810746b`, then a reserve with a valid new-key authorisation rejected, error -11 (AgentRevoked).
  - Acceptance 4b, passport revocation: revocation anchored `b2c9991766734166b7dd79180d1e1de946dad762d88202c7433ee4eb387e5a79`, fee 7.545484 CCD; the verifier then denied MAKE_PURCHASE with REVOKED.
- Final contract state: spent 10 CCD of the 10 CCD budget, contract balance 5 CCD (15 funded minus 10 spent).
- Honest notes on the run. The verifier key was rotated twice in total: the first rotation's new key was generated in the driver process and never persisted, so the next resume signed with the dead key and every authorisation failed BadSignature (-7) until a recovery rotation to a third key (`c578aae25b6d1a13acaacb03970a55aaea1438831ec8f7368b66959cd031219d`, propose `fdfb9434bbfd84546e8b34d2627bfe0e12374b6323cecfff1b24595286829186`, confirm `11f7423e419918d79ef2e6b1b981cc0acf9b5a1a4c5fe82a6909a1ff0eea5996`) restored a key the driver holds. The recorded rotation-test results stand as proven on chain at the time they ran. The driver now persists the rotated key immediately (`scripts/contract-wallet-test-branch.ts`, key-rotation block). The first deploy rejection cost 762.800102 CCD in fees with nothing deployed; the facilitator was topped up with 1,000 CCD from the human root wallet (transaction `a0b0cdb7`, block 51749191) to fund the retry.

## Merchant purchase through the contract wallet

On 7 Dec 2026 a merchant purchase settled through the contract wallet end to end, driven by `scripts/contract-purchase-agent.ts` (setup) and `scripts/run-contract-purchase.ts` (the purchase). A fresh agent was registered by the facilitator (token 1905, passport `rl_4dc6163e20fde052`, fingerprint `4dc6163e20fde0521a3f79c228aa1424b4e38fa7299a7c7f9018458352a849d0`), rooted at the facilitator account like the proof branch, with no Agent Card, so the badge step passes it as none and the passport chain decides alone. The verifier answered ALLOW for READ_DATA and for MAKE_PURCHASE. The contract budget was set to 10 CCD total, 10 CCD per transaction maximum, 10 CCD daily limit. The purchase endpoint (`api/contract-purchase.ts`) then verified the chain, issued a signed authorisation for exactly 1 CCD to the human root account acting as the demo merchant, reserved inside the contract, and settled. The four live demo agents (1703/1704/1705/1754) were never touched.

- Setup: register `2f0547f95432722f8104010a6587ecbb7ce18e745aae9fea33ec2703ac61c443`, fee 23.269050 CCD; role metadata `75c2fcc5b82a3e73e53b71c5b1788f93469e2d74c989e559e5f8d871e9bd91d3`, fee 18.559710 CCD; fingerprint metadata `624d7b11ca2dce10510a5a6d05090223e1a464a5a8568b8eb8653ae3a0476b16`, fee 21.176010 CCD; passport anchor `617b38a1d76d3fc63c2946d71bdca9dcf499fab3f157cbc14f765d03884ce5ec`, fee 6.588804 CCD; budget `23bacf5a8286080b8c143627fec7321efb8a33a7500791506e20880490162025`, fee 12.558239 CCD.
- Reserve: `f8e031a77a183b6a71b1f3b2b57b73b436e7ea4108f953e735af38fc2318fa9f`, finalised, success, fee 20.631392 CCD, reservation 8.
- Settle: `178ff0805e2a3dfb4e78ebc0ca98aafa16abf22b70fb2a69160acb895a69332f`, finalised, success, fee 18.207311 CCD. The settle trace shows exactly 1 CCD to the human root account `2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8`.
- State after: purchase agent budget spent 1 CCD of 10 CCD, reserved 0, not revoked; contract balance 4 CCD (15 funded minus 10 spent in the proof minus 1 settled here). Machine readable record in `docs/contract-purchase-run.json`; agent setup state in `docs/contract-purchase-agent.json`.
- How it ran, honestly. The endpoint logic ran in process with a native client submitter, the transport proven for writes from the build machine; the deployed endpoint uses the gRPC web submitter on Vercel. The authorisation was signed with the contract's verifier key at the time (`c578aae2...`, the test branch key). The deployed endpoint's `ROOTLINE_VERIFIER_SIGNING_KEY` was a different key (`d9717fbd...`), so authorisations from the deployed endpoint would have been rejected by the contract with BadSignature (-7). Later on 7 Dec 2026 the contract key was rotated on chain to the deployed endpoint's key, on Isaiah's decision, rather than moving the secret into Vercel: propose `5f7989843fc39c94b8d56cc827b08c54141d94ee5672ed2a142f2fdac766b0f7`, fee 9.959239 CCD; confirm after the 60 second delay `d75e695b86735d0e4d974302bb77e4885013322f450f9e100681fa8a29bb8348`, fee 9.522524 CCD. The contract now trusts `d9717fbd2cd23c460d389df05eb7e1321c4913980bc7260efb64f41f945849d5`. Verified the same day: the deployed contract-approve endpoint answered ALLOW for agent 1905 and its signature verified locally against the contract's trusted key. The 19 of 19 proof record above stands as history under the earlier keys.
- Two bugs were found by this live run and fixed before the purchase settled, each with tests. First, the registry client returned the agent wallet as raw hex while authorisation signing expects the base58 address, so signing failed closed with a malformed address; `parseOptionalAddress` now encodes the base58 address at the boundary. Second, the energy cap sizing ignored the transaction base energy the node adds on top of the execution cap, so the node refused the reserve at a 36.46 CCD facilitator balance; the sizing now subtracts a 1,000 NRG base allowance. Neither failure spent any CCD: both refused before submission. The facilitator was topped up with 60 CCD from the payer demo account (transaction `4fb0d3df12c269643383cbf3a99f5f3f4d81b46c29c96ee7e4a859a93aad98a1`, fee 5.350066 CCD) so reserve and settle were not balance starved after setup spent 82.151813 CCD.

## Revocation against spending demonstration

On 7 Dec 2026 the revocation story was run as one continuous flow against spending, driven by `scripts/revocation-spending-demo.ts`, on a disposable facilitator rooted branch. The parent is token 1825 with a fresh passport (`rl_6aaeb798d61bbf9f`, fingerprint `6aaeb798d61bbf9f2b8a6cfa2d2044f5976a1f69e0751346a077f089ee171202`, depth 0, max spend 10 CCD); the child is token 1905 with a fresh passport (`rl_fa7d75c3ad7c6f55`, fingerprint `fa7d75c3ad7c6f55516013fbb9bdb8eb0af7b65331cc4ac3034ce5a405d5c375`, depth 1, max spend 5 CCD, granted by the parent). Both passports were anchored on chain: parent `953b4cd789a109205d4e31c065076a36fa5855b5ad28a42f168d912b5c19a769`, fee 6.549927 CCD; child `2e151efd1085eba6d2cba19d447ebec71ead3225a1d6e82248aa7ddef90ffca6`, fee 6.549927 CCD. The merchant is the payer account `31DVK95f9b2rs8j6hp88vkTuuNoQYU6nBpAeDqkV89BxJbFK6j`. The four live demo agents (1703/1704/1705/1754) and the human root account and keys were never touched. Machine readable record: `docs/revocation-spending-demo.json`.

- Funding, honestly. The facilitator held 38.143280 CCD, less than this flow's fees. A disposable account `32YpvssqpDn2fkUrZ32bChEmKu1Y3TUrf51cx3fxehEYXKvo6p` (credential 2 under the existing mock testnet identity, deployment `c8e8a5870bf1e0d5a1de38e1f9f618aafc9dcf14b7a51dc7d85c8cd13ffb9848`) claimed the testnet faucet drop of 20,000 CCD and transferred 300 CCD to the facilitator, transaction `561d8e5fb9289295fa894d03289755813ac632e9acd165f108670887021101e4`, fee 5.318498 CCD. Testnet only, no real value.
- Before: the verifier answered ALLOW for the child's MAKE_PURCHASE of 1 CCD, chain valid from the facilitator root principal. Contract balance 4 CCD; child budget spent 1 CCD of 10 CCD, not revoked; merchant balance 32.779850 CCD.
- Child purchase settles. The verifier issued a signed authorisation; reserve `2e8c3ad63befb5f22fc8b8fb5b36cf1b7c0a535dfedc90c70a7a20c9ad766aaf`, finalised success, fee 21.486307 CCD, reservation 9; settle `cd3477ce04809387445effc69bf31a8bfbb6c95677a145669f5334f83bb55a72`, finalised success, fee 18.195420 CCD. Exactly 1 CCD moved from the contract to the merchant: contract 4 CCD to 3 CCD, merchant 32.779850 CCD to 33.779850 CCD, child budget spent 2 CCD of 10 CCD.
- Contract layer denies. A second authorisation for the child was signed while authority was still valid. The contract owner then revoked the child in the contract, transaction `f5a0d556cda85ac1251f093aabdb597b58caae5636c46866a1ba163552f6b8e8`, finalised success, fee 11.709188 CCD. The pre-signed authorisation was submitted as a reserve, transaction `85ae12a307d3d1109851fd1cd77fbbe8c2f01ef69c2179ab5807b52cc5806c44`, finalised as reject, fee 11.613647 CCD, contract logic reason -11, which is `ContractError::AgentRevoked` in `contracts/spend-wallet/src/lib.rs`. No funds moved: contract balance stayed 3 CCD and the merchant balance stayed 33.779850 CCD. A valid verifier signature does not override on chain revocation.
- Verifier layer denies. The parent passport revocation was anchored on chain, transaction `467e51188ca95d799ca4897c314377b35d75d3f567504e0242c456444f86ae45`, finalised success, fee 7.399188 CCD. The verifier then answered DENY REVOKED_ANCESTOR for the child's MAKE_PURCHASE, and the contract authorisation issuer refused to sign a new authorisation with the same reason. No funds moved: contract balance 3 CCD, merchant balance 33.779850 CCD, child budget spent 2 CCD of 10 CCD, revoked true.
- Claim boundary. This branch is facilitator rooted, not human rooted, and neither agent carries an Agent Card, so the badge step passes as none and the passport chain decides. What it proves is the spending sequence: authority checked before the contract pays, then revocation stopping the next purchase at both the contract layer and the verifier layer, with balances proving nothing moved on the denied attempts. Every transaction above was verified finalised through the wallet proxy.

## First outside purchase

On 7 Dec 2026 the hosted dataset merchant settled its first outside purchase. Christian (Blessed) created his own Concordium testnet account `4erncWQ74A7F7zobsJoD4FEDGLtRvHSjGoKJs3iJ1yyjfgfKu6` locally (creation `b4c2b1990a77b2b09269552ad666ea706b942f7ac4ac25cf645cc80be90f42c8`, finalised; testnet identity issued without document verification; seed never left his machine), claimed the 20,000 CCD faucet drop, and ran `scripts/outside-buyer-buy.ts` from his own machine. The endpoint verified token 1703 authority first and answered 402 ALLOW with no dataset rows; he signed the 1 test CCD payment from his own account; the facilitator sponsored settlement gas (6.869188 CCD); the dataset was delivered only after settlement.

- Payment: `fede902769f678d1c6e92263020e9d72844b1277699431986f797e4118cfa361`, finalised, success, exactly 1 CCD from `4erncWQ74A7F7zobsJoD4FEDGLtRvHSjGoKJs3iJ1yyjfgfKu6` to the human root account `2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8`. Payer balance after: 19,999 CCD.
- Claim boundary: one outside buyer, one purchase, pilot evidence, not adoption. An earlier internal paid run from a ROOTLINE created account (tx `989e344eedc1788ca64ffb6350b78c4a8ca8970f18da3925c88ffcc4727a1472`) proved the paid path before Christian ran it and is not counted as outside.
- Denial side, same evening: Christian also attempted a dataset purchase as token 1705 from his own machine and received DENY ACTION_NOT_PERMITTED with no 402, no payment and no dataset, proving authority is checked before money moves from an outside machine as well.
