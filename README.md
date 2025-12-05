# Blockchain Security Toolkit

Advanced security analysis tools for detecting sybil attacks, airdrop farming, and analyzing wallet risk patterns on blockchain networks. Built for Solana but concepts apply to any blockchain.

## 🔐 Features

### 1. **Sybil Attack Detector** (Python)
Identifies airdrop farming by analyzing token flow patterns and detecting consolidation behaviors.

**Use Case**: Detect users who created multiple wallets to farm your airdrop, then consolidated tokens into a single wallet.

**How it works:**
- Analyzes token transfers from your distribution wallet
- Identifies tokens flowing into a consolidation wallet
- Cross-references to find wallets that received from you AND sent to consolidation
- Generates blacklist of confirmed sybil accounts

### 2. **Wallet Risk Analyzer** (JavaScript)
Proactive risk assessment tool that analyzes wallet patterns BEFORE token distribution.

**Use Case**: Screen airdrop participants before distributing tokens to identify suspicious wallets.

**Risk Factors Analyzed:**
- Wallet age (flags newly created wallets)
- Transaction history (flags low-activity accounts)
- Balance patterns (flags dust/unfunded wallets)
- Temporal clustering (flags bulk-created wallets)
- Multi-factor risk scoring

## 🚀 Installation

```bash
npm install
```

**Python dependencies** (for sybil-detector.py):
```bash
# None required - uses only standard library
```

## 🔧 Usage

### Wallet Risk Analyzer

**Analyze a list of wallet addresses:**

```bash
node wallet-risk-analyzer.js wallets.txt
```

**Input format** (`wallets.txt`):
```
7xJ9F2HaK3mF8vN9pQ2rL4bS6cT1dY8wZ3hX5gR9jA2k
9kR2L3mN4pQ5rS6tU7vW8xY9zA1bC2dE3fG4hH5iJ6k
# Comments start with #
```

**Output:**
- `risk-analysis.json` - Full detailed report
- `flagged-wallets.txt` - List of high-risk addresses

**Customize thresholds:**
Edit the `THRESHOLDS` object in `wallet-risk-analyzer.js`:
```javascript
const THRESHOLDS = {
    MIN_AGE_DAYS: 7,              // Adjust minimum wallet age
    MIN_TRANSACTION_COUNT: 5,      // Adjust minimum transaction count
    MAX_SOL_BALANCE: 0.001,        // Adjust dust threshold
    CREATION_WINDOW_HOURS: 24,     // Adjust clustering window
};
```

### Sybil Attack Detector

**Configure and run:**

1. Edit `sybil-detector.py` configuration:
```python
TOKEN_MINT = "YOUR_TOKEN_MINT_ADDRESS"
SOURCE_WALLET = "YOUR_DISTRIBUTION_WALLET"
CONSOLIDATION_WALLET = "SUSPECTED_CONSOLIDATION_WALLET"
```

2. Run detection:
```bash
python3 sybil-detector.py
```

**Output:**
- Console output showing detected patterns
- `sybil-report.txt` - List of confirmed sybil accounts

## 📊 Understanding Risk Scores

### Wallet Risk Analyzer Scoring

| Risk Level | Score | Action |
|------------|-------|--------|
| **High Risk** | 7+ | Strongly consider exclusion |
| **Medium Risk** | 4-6 | Manual review recommended |
| **Low Risk** | 0-3 | Likely legitimate |

**Risk factors and weights:**
- New wallet (< 7 days): +3 points
- Low activity (< 5 txs): +2 points
- Dust balance: +2 points
- No balance: +3 points
- Creation cluster: +2 points

### Sybil Detection Confidence

The sybil detector looks for **definitive proof**:
- Wallet received tokens from your distribution
- Same wallet sent tokens to consolidation address
- This is strong evidence of farming behavior

## 🎯 Use Cases

### Pre-Distribution Screening
```bash
# Before your airdrop:
node wallet-risk-analyzer.js airdrop-participants.txt

# Review flagged-wallets.txt
# Exclude high-risk wallets from distribution
```

### Post-Distribution Investigation
```bash
# After discovering consolidation:
# Edit sybil-detector.py with your addresses
python3 sybil-detector.py

# Get list of confirmed farmers
# Use for future blacklisting
```

### NFT Mint Protection
```bash
# Screen allowlist entries:
node wallet-risk-analyzer.js nft-allowlist.txt

# Flag suspicious patterns before mint
```

### Token Giveaway Security
```bash
# Analyze social media entries:
node wallet-risk-analyzer.js twitter-entries.txt

# Detect bot networks and bulk wallets
```

## 🛡️ Security Best Practices

### For Airdrops
1. ✅ Always screen participants before distribution
2. ✅ Set minimum wallet age requirements (7+ days)
3. ✅ Require minimum transaction history
4. ✅ Check for temporal clustering patterns
5. ✅ Monitor for post-distribution consolidation

### For Giveaways
1. ✅ Use wallet risk analyzer on all entries
2. ✅ Exclude high-risk wallets automatically
3. ✅ Manually review medium-risk wallets
4. ✅ Keep historical data for pattern analysis
5. ✅ Monitor for repeated offenders

### Red Flags to Watch For
- 🚩 Multiple wallets created within minutes/hours
- 🚩 Wallets with no transaction history
- 🚩 Unfunded wallets (no SOL for transactions)
- 🚩 Dust balances (just enough for rent-exempt)
- 🚩 Immediate consolidation after receiving tokens

## 🔬 Technical Details

### RPC Calls Used
- `getSignaturesForAddress` - Transaction history
- `getTransaction` - Detailed transaction data
- `getAccountInfo` - Account existence check
- `getBalance` - SOL balance

### Rate Limiting
Both tools implement rate limiting (400ms delay) to respect RPC provider limits. For large datasets, consider using a paid RPC provider or running overnight.

### Data Sources
- **On-chain data only** - No external APIs required
- **Direct RPC access** - No intermediary services
- **Real-time analysis** - Current blockchain state

## 📈 Example Workflow

### Complete Airdrop Security Process

1. **Collect Entries**
```bash
# Export wallet addresses to wallets.txt
```

2. **Pre-Screen Participants**
```bash
node wallet-risk-analyzer.js wallets.txt
# Review risk-analysis.json
```

3. **Clean Participant List**
```bash
# Remove flagged wallets from distribution
# Keep flagged-wallets.txt for records
```

4. **Execute Distribution**
```bash
# Distribute tokens to approved wallets
```

5. **Monitor for Farming**
```bash
# Watch for consolidation patterns
# Run sybil-detector.py if suspicious activity detected
```

6. **Update Blacklist**
```bash
# Merge sybil-report.txt into permanent blacklist
# Use for future airdrops/giveaways
```

## 🎓 Educational Value

These tools demonstrate:
- **Blockchain forensics** techniques
- **Pattern recognition** algorithms
- **Risk scoring** methodologies
- **RPC interaction** best practices
- **Anti-fraud** system architecture

## ⚠️ Limitations

- **RPC dependent** - Requires reliable RPC access
- **Historical data** - Only analyzes available transaction history
- **False positives** - New legitimate users may be flagged
- **Sophisticated attacks** - May not catch all advanced farming techniques
- **Manual review** - High-risk doesn't always mean malicious

## 💡 Future Enhancements

Potential additions:
- Machine learning risk scoring
- Cross-chain analysis
- Token holder behavior patterns
- Social graph analysis
- Automated whitelist management
- Real-time monitoring dashboard

## 🤝 Contributing

Contributions welcome! This toolkit is designed for the security-conscious blockchain developer community.

## 📄 License

MIT License - Free to use, modify, and distribute.

## 🔗 Related Resources

- [Solana RPC Methods](https://docs.solana.com/api/http)
- [Sybil Attack Overview](https://en.wikipedia.org/wiki/Sybil_attack)
- [Airdrop Best Practices](https://docs.solana.com/cluster/stake-delegation-and-rewards)

---

**Note:** These tools are for defensive security purposes only. Always respect user privacy and comply with applicable regulations when analyzing blockchain data.
