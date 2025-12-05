#!/usr/bin/env node

/**
 * Wallet Risk Analyzer
 * Analyzes wallet patterns to detect suspicious behavior
 * Use this BEFORE distributing tokens to identify potential sybil accounts
 */

const { Connection, PublicKey } = require('@solana/web3.js');
const fs = require('fs');

// Configuration
const RPC_URL = process.env.RPC_URL || 'https://api.mainnet-beta.solana.com';
const INPUT_FILE = process.argv[2] || './wallets.txt';
const OUTPUT_FILE = './risk-analysis.json';
const FLAGGED_FILE = './flagged-wallets.txt';

// Risk thresholds (configurable)
const THRESHOLDS = {
    MIN_AGE_DAYS: 7,              // Wallet should be older than 7 days
    MIN_TRANSACTION_COUNT: 5,      // Minimum legitimate transaction count
    MAX_SOL_BALANCE: 0.001,        // Suspicious if very low balance
    MIN_SOL_BALANCE: 0.0001,       // Flag if below rent-exempt
    CREATION_WINDOW_HOURS: 24,     // Flag if many wallets created within 24hrs
};

console.log('\n🔍 WALLET RISK ANALYZER');
console.log('='.repeat(80));
console.log('Analyzing wallet patterns for suspicious behavior...');
console.log('='.repeat(80));

async function main() {
    // Load wallet addresses
    console.log('\n📥 Loading wallet addresses...');
    if (!fs.existsSync(INPUT_FILE)) {
        console.error(`❌ Error: ${INPUT_FILE} not found!`);
        console.log('Usage: node wallet-risk-analyzer.js <wallet-list.txt>');
        process.exit(1);
    }

    const wallets = fs.readFileSync(INPUT_FILE, 'utf-8')
        .split('\n')
        .map(line => line.trim())
        .filter(line => line && !line.startsWith('#'));

    console.log(`✅ Loaded ${wallets.length} wallet addresses`);

    // Connect to Solana
    console.log('\n🌐 Connecting to Solana RPC...');
    const connection = new Connection(RPC_URL, 'confirmed');

    const results = {
        totalAnalyzed: 0,
        highRisk: [],
        mediumRisk: [],
        lowRisk: [],
        errors: [],
        flags: {
            tooNew: [],
            lowActivity: [],
            dustBalance: [],
            noBalance: [],
            creationCluster: []
        }
    };

    console.log('\n🔎 Analyzing wallets...\n');

    const walletMetadata = [];

    // Analyze each wallet
    for (let i = 0; i < wallets.length; i++) {
        const address = wallets[i];
        console.log(`[${i + 1}/${wallets.length}] ${address}...`);

        try {
            const pubkey = new PublicKey(address);

            // Get account info
            const accountInfo = await connection.getAccountInfo(pubkey);

            // Get transaction history
            const signatures = await connection.getSignaturesForAddress(pubkey, { limit: 1000 });

            // Get SOL balance
            const balance = await connection.getBalance(pubkey);

            // Calculate wallet age
            const oldestSig = signatures.length > 0 ? signatures[signatures.length - 1] : null;
            const creationTime = oldestSig ? oldestSig.blockTime * 1000 : Date.now();
            const ageInDays = (Date.now() - creationTime) / (1000 * 60 * 60 * 24);

            const metadata = {
                address: address,
                balance: balance / 1e9,
                transactionCount: signatures.length,
                ageInDays: ageInDays,
                creationTimestamp: creationTime,
                hasData: accountInfo !== null,
                riskScore: 0,
                flags: []
            };

            // Risk Factor 1: New wallet
            if (ageInDays < THRESHOLDS.MIN_AGE_DAYS) {
                metadata.flags.push(`NEW_WALLET (${ageInDays.toFixed(1)} days)`);
                metadata.riskScore += 3;
                results.flags.tooNew.push(address);
            }

            // Risk Factor 2: Low activity
            if (signatures.length < THRESHOLDS.MIN_TRANSACTION_COUNT) {
                metadata.flags.push(`LOW_ACTIVITY (${signatures.length} txs)`);
                metadata.riskScore += 2;
                results.flags.lowActivity.push(address);
            }

            // Risk Factor 3: Dust balance
            if (balance > 0 && balance / 1e9 < THRESHOLDS.MAX_SOL_BALANCE) {
                metadata.flags.push(`DUST_BALANCE (${(balance / 1e9).toFixed(6)} SOL)`);
                metadata.riskScore += 2;
                results.flags.dustBalance.push(address);
            }

            // Risk Factor 4: No balance
            if (balance === 0 || balance / 1e9 < THRESHOLDS.MIN_SOL_BALANCE) {
                metadata.flags.push(`NO_BALANCE (${(balance / 1e9).toFixed(6)} SOL)`);
                metadata.riskScore += 3;
                results.flags.noBalance.push(address);
            }

            walletMetadata.push(metadata);

            // Categorize by risk level
            if (metadata.riskScore >= 7) {
                results.highRisk.push(metadata);
                console.log(`  🚨 HIGH RISK (score: ${metadata.riskScore})`);
            } else if (metadata.riskScore >= 4) {
                results.mediumRisk.push(metadata);
                console.log(`  ⚠️  MEDIUM RISK (score: ${metadata.riskScore})`);
            } else {
                results.lowRisk.push(metadata);
                console.log(`  ✅ Low risk (score: ${metadata.riskScore})`);
            }

            if (metadata.flags.length > 0) {
                metadata.flags.forEach(flag => console.log(`     - ${flag}`));
            }

            results.totalAnalyzed++;

            // Rate limiting
            await new Promise(resolve => setTimeout(resolve, 400));

        } catch (error) {
            console.log(`  ❌ Error: ${error.message}`);
            results.errors.push({ address, error: error.message });
        }
    }

    // Detect temporal clustering
    console.log('\n🕐 Detecting creation time clusters...');
    const sortedByTime = [...walletMetadata].sort((a, b) => a.creationTimestamp - b.creationTimestamp);

    for (let i = 0; i < sortedByTime.length - 1; i++) {
        const current = sortedByTime[i];
        const cluster = [current];

        // Find wallets created within time window
        for (let j = i + 1; j < sortedByTime.length; j++) {
            const next = sortedByTime[j];
            const timeDiff = (next.creationTimestamp - current.creationTimestamp) / (1000 * 60 * 60);

            if (timeDiff <= THRESHOLDS.CREATION_WINDOW_HOURS) {
                cluster.push(next);
            } else {
                break;
            }
        }

        // Flag clusters of 3+ wallets
        if (cluster.length >= 3) {
            cluster.forEach(wallet => {
                if (!wallet.flags.includes('CREATION_CLUSTER')) {
                    wallet.flags.push(`CREATION_CLUSTER (${cluster.length} wallets within ${THRESHOLDS.CREATION_WINDOW_HOURS}h)`);
                    wallet.riskScore += 2;
                    results.flags.creationCluster.push(wallet.address);

                    // Upgrade risk level if needed
                    if (wallet.riskScore >= 7 && !results.highRisk.find(w => w.address === wallet.address)) {
                        results.highRisk.push(wallet);
                        results.mediumRisk = results.mediumRisk.filter(w => w.address !== wallet.address);
                        results.lowRisk = results.lowRisk.filter(w => w.address !== wallet.address);
                    }
                }
            });
        }
    }

    // Save results
    console.log('\n💾 Saving results...');

    const report = {
        timestamp: new Date().toISOString(),
        summary: {
            totalAnalyzed: results.totalAnalyzed,
            highRisk: results.highRisk.length,
            mediumRisk: results.mediumRisk.length,
            lowRisk: results.lowRisk.length,
            errors: results.errors.length,
            flagBreakdown: {
                tooNew: results.flags.tooNew.length,
                lowActivity: results.flags.lowActivity.length,
                dustBalance: results.flags.dustBalance.length,
                noBalance: results.flags.noBalance.length,
                creationCluster: results.flags.creationCluster.length
            }
        },
        thresholds: THRESHOLDS,
        highRisk: results.highRisk,
        mediumRisk: results.mediumRisk,
        lowRisk: results.lowRisk,
        errors: results.errors
    };

    fs.writeFileSync(OUTPUT_FILE, JSON.stringify(report, null, 2));
    console.log(`✅ Full analysis: ${OUTPUT_FILE}`);

    // Save flagged wallets
    if (results.highRisk.length > 0) {
        const flaggedList = results.highRisk.map(w => w.address).join('\n');
        fs.writeFileSync(
            FLAGGED_FILE,
            `# High Risk Wallets\n` +
            `# Generated: ${new Date().toISOString()}\n` +
            `# Total: ${results.highRisk.length}\n\n` +
            flaggedList + '\n'
        );
        console.log(`✅ Flagged wallets: ${FLAGGED_FILE}`);
    }

    // Summary
    console.log('\n' + '='.repeat(80));
    console.log('📊 ANALYSIS SUMMARY');
    console.log('='.repeat(80));
    console.log(`Total analyzed: ${results.totalAnalyzed}`);
    console.log(`High risk: ${results.highRisk.length} (${((results.highRisk.length / results.totalAnalyzed) * 100).toFixed(1)}%)`);
    console.log(`Medium risk: ${results.mediumRisk.length} (${((results.mediumRisk.length / results.totalAnalyzed) * 100).toFixed(1)}%)`);
    console.log(`Low risk: ${results.lowRisk.length} (${((results.lowRisk.length / results.totalAnalyzed) * 100).toFixed(1)}%)`);
    console.log(`Errors: ${results.errors.length}`);

    console.log('\n📋 Risk Factors Detected:');
    console.log(`  🆕 New wallets: ${results.flags.tooNew.length}`);
    console.log(`  📉 Low activity: ${results.flags.lowActivity.length}`);
    console.log(`  💨 Dust balance: ${results.flags.dustBalance.length}`);
    console.log(`  💸 No balance: ${results.flags.noBalance.length}`);
    console.log(`  🕐 Creation clusters: ${results.flags.creationCluster.length}`);

    if (results.highRisk.length > 0) {
        console.log('\n🚨 HIGH RISK WALLETS (top 5):');
        results.highRisk.slice(0, 5).forEach(wallet => {
            console.log(`\n  ${wallet.address}`);
            console.log(`  Risk Score: ${wallet.riskScore} | Age: ${wallet.ageInDays.toFixed(1)}d | Txs: ${wallet.transactionCount} | Balance: ${wallet.balance.toFixed(6)} SOL`);
            console.log(`  Flags: ${wallet.flags.join(', ')}`);
        });
    }

    console.log('\n💡 Recommendations:');
    if (results.highRisk.length > 0) {
        console.log(`  - Review ${FLAGGED_FILE} before distribution`);
        console.log(`  - Consider excluding wallets with risk score >= 7`);
        console.log(`  - Manually investigate creation clusters`);
    } else {
        console.log(`  ✅ No high-risk wallets detected!`);
    }

    console.log('\n' + '='.repeat(80) + '\n');
}

main().catch(console.error);
