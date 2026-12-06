# Web3 / Smart Contract Security

## Trigger
Load when target is on Immunefi, has Solidity/Vyper source code, deploys on Ethereum/BSC/Polygon/Arbitrum/Solana, has a DeFi protocol (DEX, lending, staking, bridge, NFT marketplace), or references blockchain addresses/ABIs in scope.

---

## 10 Core Vulnerability Classes

### 1. Reentrancy
```solidity
// Vulnerable pattern
function withdraw(uint amount) public {
    require(balances[msg.sender] >= amount);
    (bool success,) = msg.sender.call{value: amount}("");  // ← External call BEFORE state update
    balances[msg.sender] -= amount;  // ← State update AFTER
}

// Attack contract
contract Attacker {
    receive() external payable {
        if (address(victim).balance > 0) {
            victim.withdraw(1 ether);  // Reenter before balance updated
        }
    }
}

// Detection: Search for external calls BEFORE state updates
// Look for: .call{value:}, .transfer(), .send() before storage writes
// Check-Effects-Interactions pattern violation
```

### 2. Integer Overflow / Underflow (Pre-Solidity 0.8)
```solidity
// Contracts < 0.8.0 without SafeMath
uint256 balance = 0;
balance -= 1;  // Wraps to 2^256 - 1

// Check: pragma solidity version
// If < 0.8: look for arithmetic without SafeMath
// Exploitable in: token transfers, reward calculations, timestamps
```

### 3. Access Control Issues
```solidity
// Missing access modifier
function mint(address to, uint amount) public {  // Should be onlyOwner/onlyMinter
    _mint(to, amount);
}

// Weak role check
function initialize(address owner) public {
    require(!initialized);  // No check on who calls this
    _owner = owner;  // Attacker calls first → owns contract
}

// Checklist:
// □ All admin functions have onlyOwner/onlyRole
// □ initialize() can only be called once AND only by deployer
// □ Proxy upgrade functions protected
// □ setX() functions restricted appropriately
```

### 4. Flash Loan Attacks
```
// Flash loan enables temporary ownership of massive capital
// Attack pattern: 
1. Borrow $500M in one tx (no collateral)
2. Manipulate AMM price with borrowed funds
3. Exploit any contract that relies on that price
4. Repay loan in same tx

// Vulnerable if contract uses:
// - spot price from AMM as oracle
// - balanceOf() checks that can be manipulated intra-tx
// - totalSupply() as price reference

// Test: Does protocol use TWAP oracle or spot price?
// Spot price from Uniswap/Curve = flash-loan manipulatable
```

### 5. Oracle Manipulation
```solidity
// Vulnerable: using spot price
function getPrice() public view returns (uint) {
    return uniswapPair.price0CumulativeLast();  // Manipulatable
}

// Safe: TWAP oracle
// Look for: Chainlink, Uniswap TWAP, Pyth → these are robust
// Look for: AMM spot price, getReserves() → manipulatable

// Impact: Any protocol that borrows/lends/liquidates based on price
// Flash loan + oracle manipulation → drain lending pool
```

### 6. Front-Running / MEV
```
// Transactions are public in mempool before confirmation
// Miners/searchers can reorder, insert, or sandwich

// Vulnerable patterns:
// - approve() then transferFrom() can be front-run
// - DEX trade: attacker sees your slippage tolerance, sandwiches
// - NFT mint at known price: front-run with higher gas

// Test: Does protocol have slippage protection? deadline parameter?
// Missing: minAmountOut=0 in swaps → infinite slippage → sandwich attack
```

### 7. Signature Replay
```solidity
// Vulnerable: no nonce, no chainId, no expiry
function executeWithSig(address to, uint amount, bytes memory sig) public {
    address signer = recoverSigner(keccak256(abi.encode(to, amount)), sig);
    // Can replay same sig on other chains or Repeatedly
}

// Must have: nonce per user, chainId in signed message, expiry timestamp
// EIP-712: structured data signing → check implementation
// Cross-chain replay: same sig valid on fork/testnet/other EVM chain
```

### 8. Improper Input Validation
```solidity
// Delegate call with user-controlled target
function execute(address target, bytes calldata data) public {
    (bool success,) = target.delegatecall(data);  // Attacker controls target
}

// Unchecked return values
token.transfer(to, amount);  // Returns false on failure, doesn't revert

// tx.origin authentication
require(tx.origin == owner);  // Phishing attack bypasses this
// Should use msg.sender
```

### 9. Logic Errors in DeFi Math
```
// Precision loss
uint result = (a * b) / 1e18;  // If a*b < 1e18, result = 0
// Round-down manipulation: repeatedly transact tiny amounts → drain

// Token with fee-on-transfer
// Protocol receives less tokens than expected → accounting error
// Test: integrate USDT/deflationary tokens

// Rebasing tokens
// If totalSupply changes automatically, shares/ratios break
```

### 10. Upgrade & Proxy Vulnerabilities
```solidity
// Uninitialized implementation contract
// Deploy implementation → call initialize() on it directly
// Set yourself as owner → selfDestruct → breaks proxy

// Storage collision in upgradeable proxies
// Admin slot: 0xb53127684... must not overlap with implementation storage

// UUPS: upgradeTo() must be protected in implementation
// If not: anyone calls upgradeTo(attacker_contract) → takeover

// Check with: slither --detect uninitialized-local,suicidal
```

---

## Phase — Automated Analysis

```bash
# Slither — static analysis
pip install slither-analyzer
slither Contract.sol --detect all
slither Contract.sol --detect reentrancy-eth,unprotected-upgrade

# Mythril — symbolic execution
pip install mythril
myth analyze Contract.sol --execution-timeout 300

# Echidna — fuzzing
# echidna-test Contract.sol --config config.yaml

# Foundry test suite
forge test -vvvv  # Run existing tests with verbose output
forge coverage   # Check test coverage
```

---

## Immunefi Report Structure
```
Title: Reentrancy in withdraw() drains entire vault

Summary: The withdraw() function performs an external call before updating
the user's balance, allowing a malicious contract to drain all funds.

Vulnerability Detail:
[Code snippet with line numbers]

Impact: Complete loss of user funds (TVL: ~$Xm)

Proof of Concept:
[Foundry test or Hardhat script showing exploit]

Recommended Fix:
Add ReentrancyGuard or apply checks-effects-interactions pattern.
```

## Severity (Immunefi Scale)
| Impact | Severity |
|---|---|
| Direct theft of user funds | Critical |
| Permanent freeze of funds | Critical |
| Protocol insolvency | Critical |
| Griefing (DoS) | Medium–High |
| Governance manipulation | High |
| Front-running | Low–Medium |
| Info leak from blockchain | Low |

## Platforms
- **Immunefi** — DeFi/Web3 primary platform, largest payouts
- **Code4rena** — Contest-based audits
- **Sherlock** — Competitive audits with judge arbitration
- **HackerOne** — Some Web3 companies list here too
