#!/usr/bin/env python3
"""
Blockchain Sybil Attack Detector
Identifies airdrop farming patterns by analyzing transaction flows
"""

import json
import urllib.request
import time
from collections import defaultdict

# Configuration - Edit these for your use case
RPC_URL = "https://api.mainnet-beta.solana.com"
TOKEN_MINT = "YOUR_TOKEN_MINT_ADDRESS"  # The token you're analyzing
SOURCE_WALLET = "SOURCE_WALLET_ADDRESS"  # Wallet that distributed tokens
CONSOLIDATION_WALLET = "CONSOLIDATION_WALLET_ADDRESS"  # Suspected consolidation point

def rpc_call(method, params):
    """Make JSON-RPC call to Solana blockchain"""
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params
    }

    try:
        req = urllib.request.Request(
            RPC_URL,
            data=json.dumps(payload).encode('utf-8'),
            headers={'Content-Type': 'application/json'}
        )
        with urllib.request.urlopen(req, timeout=30) as response:
            data = json.loads(response.read().decode('utf-8'))

        if "error" in data:
            return None
        return data.get("result")
    except Exception as e:
        print(f"RPC Error: {e}")
        return None

def get_signatures(address, limit=100):
    """Get transaction signatures for an address"""
    return rpc_call("getSignaturesForAddress", [address, {"limit": limit}]) or []

def get_transaction(signature):
    """Get detailed transaction information"""
    return rpc_call("getTransaction", [
        signature,
        {"encoding": "jsonParsed", "maxSupportedTransactionVersion": 0}
    ])

def extract_token_transfers(tx, token_mint):
    """Extract token transfers from a transaction"""
    if not tx or not tx.get("meta"):
        return []

    transfers = []
    pre_balances = tx["meta"].get("preTokenBalances", [])
    post_balances = tx["meta"].get("postTokenBalances", [])

    for pre in pre_balances:
        if pre.get("mint") != token_mint:
            continue

        post = next((p for p in post_balances if p["accountIndex"] == pre["accountIndex"]), None)
        if not post:
            continue

        pre_amount = float(pre.get("uiTokenAmount", {}).get("uiAmountString", 0))
        post_amount = float(post.get("uiTokenAmount", {}).get("uiAmountString", 0))
        diff = post_amount - pre_amount

        if diff != 0:
            owner = pre.get("owner") or post.get("owner")
            transfers.append({
                "owner": owner,
                "amount": abs(diff),
                "direction": "received" if diff > 0 else "sent"
            })

    return transfers

def main():
    print("\n🔍 SYBIL ATTACK DETECTOR")
    print("="*80)
    print(f"Source wallet: {SOURCE_WALLET}")
    print(f"Consolidation wallet: {CONSOLIDATION_WALLET}")
    print(f"Token mint: {TOKEN_MINT}")
    print("="*80)

    # Step 1: Find who sent TO consolidation wallet
    print("\n📥 Step 1: Analyzing incoming transfers to consolidation wallet...")
    consolidation_senders = defaultdict(float)

    sigs = get_signatures(CONSOLIDATION_WALLET, limit=50)
    print(f"Checking {len(sigs)} transactions...")

    for i, sig_info in enumerate(sigs):
        if i % 10 == 0 and i > 0:
            print(f"  Processed {i} transactions...")
            time.sleep(0.5)  # Rate limiting

        tx = get_transaction(sig_info["signature"])
        transfers = extract_token_transfers(tx, TOKEN_MINT)

        for transfer in transfers:
            # If consolidation wallet RECEIVED
            if transfer["owner"] == CONSOLIDATION_WALLET and transfer["direction"] == "received":
                # Find who sent it
                senders = [t for t in transfers if t["direction"] == "sent"]
                for sender in senders:
                    consolidation_senders[sender["owner"]] += transfer["amount"]
                    print(f"  ✅ Found: {sender['owner']} → {transfer['amount']:,.0f} tokens")

    print(f"\n✅ Found {len(consolidation_senders)} wallets sending to consolidation")

    # Step 2: Find who SOURCE sent to
    print(f"\n📤 Step 2: Analyzing outgoing transfers from source wallet...")
    source_recipients = defaultdict(float)

    sigs = get_signatures(SOURCE_WALLET, limit=100)
    print(f"Checking {len(sigs)} transactions...")

    for i, sig_info in enumerate(sigs):
        if i % 10 == 0 and i > 0:
            print(f"  Processed {i} transactions...")
            time.sleep(0.5)

        tx = get_transaction(sig_info["signature"])
        transfers = extract_token_transfers(tx, TOKEN_MINT)

        for transfer in transfers:
            # If source wallet SENT
            if transfer["owner"] == SOURCE_WALLET and transfer["direction"] == "sent":
                # Find who received it
                receivers = [t for t in transfers if t["direction"] == "received"]
                for receiver in receivers:
                    source_recipients[receiver["owner"]] += transfer["amount"]
                    print(f"  ✅ Sent to: {receiver['owner']} → {transfer['amount']:,.0f} tokens")

    print(f"\n✅ Found {len(source_recipients)} recipients from source")

    # Step 3: Cross-reference (Sybil detection)
    print(f"\n🎯 Step 3: Cross-referencing patterns...")
    print("="*80)

    sybil_accounts = []
    for wallet in consolidation_senders.keys():
        if wallet in source_recipients:
            sybil_accounts.append({
                "wallet": wallet,
                "received_from_source": source_recipients[wallet],
                "sent_to_consolidation": consolidation_senders[wallet]
            })

    if sybil_accounts:
        print(f"\n🚨 DETECTED {len(sybil_accounts)} POTENTIAL SYBIL ACCOUNTS:\n")

        total_received = 0
        for acc in sybil_accounts:
            print(f"Wallet: {acc['wallet']}")
            print(f"  Received from source: {acc['received_from_source']:,.0f} tokens")
            print(f"  Sent to consolidation: {acc['sent_to_consolidation']:,.0f} tokens")
            print()
            total_received += acc['received_from_source']

        print("="*80)
        print(f"📊 SUMMARY:")
        print(f"  Sybil accounts detected: {len(sybil_accounts)}")
        print(f"  Total tokens farmed: {total_received:,.0f}")
        print("="*80)

        # Create report
        print("\n📝 Generating report...")
        with open("sybil-report.txt", "w") as f:
            f.write("# Sybil Attack Detection Report\n")
            f.write(f"# Generated: {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"# Consolidation wallet: {CONSOLIDATION_WALLET}\n")
            f.write(f"# Source wallet: {SOURCE_WALLET}\n\n")
            for acc in sybil_accounts:
                f.write(f"{acc['wallet']}\n")

        print("✅ Report saved to: sybil-report.txt")

    else:
        print("\n❌ No matching patterns detected")
        print("Possible reasons:")
        print("  - No sybil activity present")
        print("  - Need to analyze more transaction history")
        print("  - Tokens haven't been consolidated yet")

    print("\n" + "="*80)
    print("✅ Analysis complete")
    print("="*80 + "\n")

if __name__ == "__main__":
    main()
