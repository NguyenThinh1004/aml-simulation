// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title AMLToken
/// @notice ERC-20 token that enforces anti-money-laundering rules on every transfer:
///         sanctions blacklist, frozen accounts, KYC-based limits, risk scores pushed by an
///         off-chain compliance oracle, and escrow of large or risky transfers until a
///         compliance officer approves or rejects them.
contract AMLToken {
    enum KYCLevel { NONE, BASIC, FULL }
    enum PendingStatus { NONE, PENDING, APPROVED, REJECTED }

    struct Limits {
        uint256 perTransfer; // 0 = unlimited
        uint256 daily;       // 0 = unlimited
    }

    struct PendingTransfer {
        address from;
        address to;
        uint256 amount;
        uint64 createdAt;
        PendingStatus status;
        string reason;
    }

    string public constant name = "AML Demo Token";
    string public constant symbol = "AMLT";
    uint8 public constant decimals = 0;
    uint256 public totalSupply;

    address public owner;
    mapping(address => bool) public isComplianceOfficer;

    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    mapping(address => KYCLevel) public kycLevel;
    mapping(address => bool) public blacklisted;
    mapping(address => bool) public frozen;
    mapping(address => uint8) public riskScore;           // 0..100, set by the oracle
    mapping(KYCLevel => Limits) public limits;
    mapping(address => mapping(uint256 => uint256)) public spentOnDay;

    uint256 public reportingThreshold = 10_000;
    uint8 public holdRiskScore = 60;
    uint8 public blockRiskScore = 85;

    PendingTransfer[] public pendingTransfers;
    uint256 public escrowed;

    // ------------------------------------------------------------------ events
    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);
    event KYCUpdated(address indexed account, KYCLevel level);
    event BlacklistUpdated(address indexed account, bool blacklisted, string reason);
    event FrozenUpdated(address indexed account, bool frozen);
    event RiskScoreUpdated(address indexed account, uint8 score);
    event TransferHeld(uint256 indexed id, address indexed from, address indexed to,
                       uint256 amount, string reason);
    event TransferReleased(uint256 indexed id, address indexed officer);
    event TransferRejected(uint256 indexed id, address indexed officer);

    // ------------------------------------------------------------------ errors
    error NotOwner();
    error NotComplianceOfficer();
    error ZeroAddress();
    error AddressBlacklisted(address account);
    error AccountFrozen(address account);
    error RiskTooHigh(address account, uint8 score);
    error InsufficientBalance(uint256 available, uint256 required);
    error InsufficientAllowance(uint256 available, uint256 required);
    error ExceedsTransferLimit(uint256 limit, uint256 amount);
    error ExceedsDailyLimit(uint256 limit, uint256 total);
    error NotPending(uint256 id);
    error LengthMismatch();

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    modifier onlyOfficer() {
        if (!isComplianceOfficer[msg.sender]) revert NotComplianceOfficer();
        _;
    }

    constructor(uint256 initialSupply) {
        owner = msg.sender;
        isComplianceOfficer[msg.sender] = true;
        kycLevel[msg.sender] = KYCLevel.FULL;
        limits[KYCLevel.NONE] = Limits(3_000, 10_000);
        limits[KYCLevel.BASIC] = Limits(10_000, 30_000);
        limits[KYCLevel.FULL] = Limits(0, 0);
        _mint(msg.sender, initialSupply);
    }

    // ------------------------------------------------------------------ ERC-20
    function transfer(address to, uint256 amount) external returns (bool) {
        _screenedTransfer(msg.sender, to, amount);
        return true;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        uint256 allowed = allowance[from][msg.sender];
        if (allowed < amount) revert InsufficientAllowance(allowed, amount);
        allowance[from][msg.sender] = allowed - amount;
        _screenedTransfer(from, to, amount);
        return true;
    }

    // --------------------------------------------------------- AML enforcement
    function _screenedTransfer(address from, address to, uint256 amount) internal {
        if (to == address(0)) revert ZeroAddress();
        if (blacklisted[from]) revert AddressBlacklisted(from);
        if (blacklisted[to]) revert AddressBlacklisted(to);
        if (frozen[from]) revert AccountFrozen(from);
        if (frozen[to]) revert AccountFrozen(to);
        if (riskScore[from] >= blockRiskScore) revert RiskTooHigh(from, riskScore[from]);
        if (balanceOf[from] < amount) revert InsufficientBalance(balanceOf[from], amount);

        Limits memory lim = limits[kycLevel[from]];
        if (lim.perTransfer != 0 && amount > lim.perTransfer) {
            revert ExceedsTransferLimit(lim.perTransfer, amount);
        }
        uint256 day = block.timestamp / 1 days;
        uint256 spent = spentOnDay[from][day] + amount;
        if (lim.daily != 0 && spent > lim.daily) revert ExceedsDailyLimit(lim.daily, spent);
        spentOnDay[from][day] = spent;

        string memory reason = "";
        if (amount >= reportingThreshold) {
            reason = "amount at or above reporting threshold";
        } else if (riskScore[from] >= holdRiskScore) {
            reason = "sender risk score requires review";
        } else if (riskScore[to] >= holdRiskScore) {
            reason = "receiver risk score requires review";
        }
        if (bytes(reason).length != 0) {
            _hold(from, to, amount, reason);
        } else {
            _move(from, to, amount);
        }
    }

    function _hold(address from, address to, uint256 amount, string memory reason) internal {
        _move(from, address(this), amount);
        escrowed += amount;
        pendingTransfers.push(PendingTransfer(from, to, amount, uint64(block.timestamp),
                                              PendingStatus.PENDING, reason));
        emit TransferHeld(pendingTransfers.length - 1, from, to, amount, reason);
    }

    function approvePending(uint256 id) external onlyOfficer {
        PendingTransfer storage p = _pending(id);
        if (blacklisted[p.to]) revert AddressBlacklisted(p.to);
        p.status = PendingStatus.APPROVED;
        escrowed -= p.amount;
        _move(address(this), p.to, p.amount);
        emit TransferReleased(id, msg.sender);
    }

    function rejectPending(uint256 id) external onlyOfficer {
        PendingTransfer storage p = _pending(id);
        p.status = PendingStatus.REJECTED;
        escrowed -= p.amount;
        _move(address(this), p.from, p.amount);
        emit TransferRejected(id, msg.sender);
    }

    function pendingCount() external view returns (uint256) {
        return pendingTransfers.length;
    }

    function _pending(uint256 id) internal view returns (PendingTransfer storage p) {
        if (id >= pendingTransfers.length) revert NotPending(id);
        p = pendingTransfers[id];
        if (p.status != PendingStatus.PENDING) revert NotPending(id);
    }

    // ------------------------------------------------------ compliance admin
    function setComplianceOfficer(address account, bool enabled) external onlyOwner {
        isComplianceOfficer[account] = enabled;
    }

    function setKYC(address account, KYCLevel level) external onlyOfficer {
        kycLevel[account] = level;
        emit KYCUpdated(account, level);
    }

    function setBlacklisted(address account, bool value, string calldata reason)
        external
        onlyOfficer
    {
        blacklisted[account] = value;
        emit BlacklistUpdated(account, value, reason);
    }

    function setFrozen(address account, bool value) external onlyOfficer {
        frozen[account] = value;
        emit FrozenUpdated(account, value);
    }

    function setRiskScore(address account, uint8 score) external onlyOfficer {
        riskScore[account] = score > 100 ? 100 : score;
        emit RiskScoreUpdated(account, riskScore[account]);
    }

    /// @notice Batch update used by the off-chain compliance oracle.
    function setComplianceData(
        address[] calldata accounts,
        KYCLevel[] calldata levels,
        uint8[] calldata scores,
        bool[] calldata blacklist
    ) external onlyOfficer {
        uint256 n = accounts.length;
        if (levels.length != n || scores.length != n || blacklist.length != n) {
            revert LengthMismatch();
        }
        for (uint256 i = 0; i < n; i++) {
            address account = accounts[i];
            if (kycLevel[account] != levels[i]) {
                kycLevel[account] = levels[i];
                emit KYCUpdated(account, levels[i]);
            }
            uint8 score = scores[i] > 100 ? 100 : scores[i];
            if (riskScore[account] != score) {
                riskScore[account] = score;
                emit RiskScoreUpdated(account, score);
            }
            if (blacklisted[account] != blacklist[i]) {
                blacklisted[account] = blacklist[i];
                emit BlacklistUpdated(account, blacklist[i], "compliance oracle");
            }
        }
    }

    function setLimits(KYCLevel level, uint256 perTransfer, uint256 daily) external onlyOwner {
        limits[level] = Limits(perTransfer, daily);
    }

    function setThresholds(uint256 reporting, uint8 holdScore, uint8 blockScore)
        external
        onlyOwner
    {
        reportingThreshold = reporting;
        holdRiskScore = holdScore;
        blockRiskScore = blockScore;
    }

    function mint(address to, uint256 amount) external onlyOwner {
        _mint(to, amount);
    }

    // ------------------------------------------------------------- internals
    function _mint(address to, uint256 amount) internal {
        if (to == address(0)) revert ZeroAddress();
        totalSupply += amount;
        balanceOf[to] += amount;
        emit Transfer(address(0), to, amount);
    }

    function _move(address from, address to, uint256 amount) internal {
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        emit Transfer(from, to, amount);
    }
}
