// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

/// @title ERC-165 Standard Interface Detection
interface IERC165 {
    function supportsInterface(bytes4 interfaceId) external view returns (bool);
}

/// @title ERC-918 Mineable Token Interface
/// @notice Reference: https://eips.ethereum.org/EIPS/eip-918
interface IERC918 {
    event Mint(
        address indexed from,
        uint256 rewardAmount,
        uint256 epochCount,
        bytes32 newChallengeNumber
    );

    function mint(uint256 nonce, bytes32 challengeDigest) external returns (bool success);
    function getChallengeNumber() external view returns (bytes32);
    function getMiningDifficulty() external view returns (uint256);
    function getMiningTarget() external view returns (uint256);
    function getMiningReward() external view returns (uint256);
}

/// @title ERC-2612 Permit Extension
interface IERC2612 {
    function permit(
        address owner,
        address spender,
        uint256 value,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external;
    function nonces(address owner) external view returns (uint256);
    function DOMAIN_SEPARATOR() external view returns (bytes32);
}

/// @title ERC-5267 Retrieval of EIP-712 Domain
interface IERC5267 {
    function eip712Domain()
        external
        view
        returns (
            bytes1 fields,
            string memory name,
            string memory version,
            uint256 chainId,
            address verifyingContract,
            bytes32 salt,
            uint256[] memory extensions
        );
}

/// @title ERC918MineableToken
/// @notice Standalone zero-dependency ERC-20 + ERC-918 + ERC-165 + ERC-2612 + ERC-5267 token.
///         Zero pre-mine, zero owner privileges, strict Low-S EIP-712 permit, exact integer math.
contract ERC918MineableToken is IERC165, IERC918, IERC2612, IERC5267 {
    // -------------------------------------------------------------------------
    // ERC-20 & EIP-712 Metadata / Supply Constants
    // -------------------------------------------------------------------------
    string public constant name = "Mock ERC918 Token";
    string public constant symbol = "M918";
    string public constant version = "1";
    uint8 public constant decimals = 8;

    uint256 public constant MAX_SUPPLY = 21_000_000 * (10 ** uint256(decimals));
    uint256 public constant INITIAL_REWARD = 50 * (10 ** uint256(decimals));

    // Exact ERC-918 PoW & Retarget Constants (0xBTC-aligned integer math)
    uint256 public constant MAX_TARGET = 2 ** 234; // Easiest target (difficulty = 1)
    uint256 public constant MIN_TARGET = 2 ** 16;  // Hardest target
    uint256 public constant BLOCKS_PER_READJUSTMENT = 1024;
    uint256 public constant TARGET_SECONDS_PER_EPOCH = 600; // 10 minutes
    uint256 public constant MAX_REWARD_ERA = 39;

    // EIP-712 & secp256k1 Low-S malleability guard
    bytes32 private constant _EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant _PERMIT_TYPEHASH =
        keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)");
    uint256 private constant _HALF_SECP256K1_N =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    // -------------------------------------------------------------------------
    // ERC-165 Interface IDs (exact XOR of 4-byte selectors)
    // -------------------------------------------------------------------------
    bytes4 private constant _INTERFACE_ID_ERC165 = type(IERC165).interfaceId;
    bytes4 private constant _INTERFACE_ID_ERC918 = type(IERC918).interfaceId;
    bytes4 private constant _INTERFACE_ID_ERC2612 = type(IERC2612).interfaceId;
    bytes4 private constant _INTERFACE_ID_ERC5267 = type(IERC5267).interfaceId;
    bytes4 private constant _INTERFACE_ID_ERC20 =
        bytes4(keccak256("totalSupply()")) ^
        bytes4(keccak256("balanceOf(address)")) ^
        bytes4(keccak256("transfer(address,uint256)")) ^
        bytes4(keccak256("allowance(address,address)")) ^
        bytes4(keccak256("approve(address,uint256)")) ^
        bytes4(keccak256("transferFrom(address,address,uint256)"));

    // -------------------------------------------------------------------------
    // ERC-20 & ERC-2612 State
    // -------------------------------------------------------------------------
    uint256 public totalSupply = MAX_SUPPLY;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    mapping(address => uint256) public nonces;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);

    // -------------------------------------------------------------------------
    // ERC-918 Mining State
    // -------------------------------------------------------------------------
    uint256 public epochCount;
    uint256 public rewardEra;
    uint256 public maxSupplyForEra;
    uint256 public tokensMinted;
    uint256 public latestDifficultyPeriodStarted;
    uint256 public miningTarget;
    bytes32 public challengeNumber;

    // Prevents replaying the same challenge solution
    mapping(bytes32 => bytes32) public solutionForChallenge;

    uint256 private immutable _CACHED_CHAIN_ID;
    bytes32 private immutable _CACHED_DOMAIN_SEPARATOR;
    bytes32 private immutable _HASHED_NAME;
    bytes32 private immutable _HASHED_VERSION;

    constructor() {
        miningTarget = MAX_TARGET;
        latestDifficultyPeriodStarted = block.timestamp;
        maxSupplyForEra = MAX_SUPPLY / 2;
        challengeNumber = blockhash(block.number > 0 ? block.number - 1 : 0);
        if (challengeNumber == bytes32(0)) {
            challengeNumber = keccak256(abi.encodePacked(address(this), block.timestamp, block.chainid));
        }

        _CACHED_CHAIN_ID = block.chainid;
        _HASHED_NAME = keccak256(bytes(name));
        _HASHED_VERSION = keccak256(bytes(version));
        _CACHED_DOMAIN_SEPARATOR = _buildDomainSeparator();
    }

    // -------------------------------------------------------------------------
    // ERC-165 Interface Detection
    // -------------------------------------------------------------------------
    function supportsInterface(bytes4 interfaceId) external pure override returns (bool) {
        return
            interfaceId == _INTERFACE_ID_ERC165 ||
            interfaceId == _INTERFACE_ID_ERC20 ||
            interfaceId == _INTERFACE_ID_ERC918 ||
            interfaceId == _INTERFACE_ID_ERC2612 ||
            interfaceId == _INTERFACE_ID_ERC5267;
    }

    // -------------------------------------------------------------------------
    // ERC-2612 Permit & ERC-5267 EIP-712 Domain
    // -------------------------------------------------------------------------
    function DOMAIN_SEPARATOR() public view override returns (bytes32) {
        return block.chainid == _CACHED_CHAIN_ID
            ? _CACHED_DOMAIN_SEPARATOR
            : _buildDomainSeparator();
    }

    function _buildDomainSeparator() private view returns (bytes32) {
        return keccak256(
            abi.encode(_EIP712_DOMAIN_TYPEHASH, _HASHED_NAME, _HASHED_VERSION, block.chainid, address(this))
        );
    }

    function eip712Domain()
        external
        view
        override
        returns (
            bytes1 fields,
            string memory domainName,
            string memory domainVersion,
            uint256 chainId,
            address verifyingContract,
            bytes32 salt,
            uint256[] memory extensions
        )
    {
        return (hex"0f", name, version, block.chainid, address(this), bytes32(0), new uint256[](0));
    }

    function permit(
        address owner,
        address spender,
        uint256 value,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external override {
        require(block.timestamp <= deadline, "ERC2612: expired deadline");
        require(uint256(s) <= _HALF_SECP256K1_N, "ERC2612: invalid signature s");
        require(v == 27 || v == 28, "ERC2612: invalid signature v");

        uint256 currentNonce = nonces[owner];
        bytes32 structHash = keccak256(
            abi.encode(_PERMIT_TYPEHASH, owner, spender, value, currentNonce, deadline)
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", DOMAIN_SEPARATOR(), structHash));
        address recovered = ecrecover(digest, v, r, s);
        require(recovered != address(0) && recovered == owner, "ERC2612: invalid signer");

        unchecked {
            nonces[owner] = currentNonce + 1;
        }
        allowance[owner][spender] = value;
        emit Approval(owner, spender, value);
    }

    // -------------------------------------------------------------------------
    // ERC-918 External View Interface
    // -------------------------------------------------------------------------
    function getChallengeNumber() external view override returns (bytes32) {
        return challengeNumber;
    }

    /// @notice Returns exact integer difficulty: floor(MAX_TARGET / miningTarget).
    function getMiningDifficulty() external view override returns (uint256) {
        return MAX_TARGET / miningTarget;
    }

    function getMiningTarget() external view override returns (uint256) {
        return miningTarget;
    }

    /// @notice Exact geometric halving reward: floor(50 * 10^8 / 2^rewardEra).
    function getMiningReward() public view override returns (uint256) {
        if (rewardEra > MAX_REWARD_ERA) return 0;
        return INITIAL_REWARD >> rewardEra;
    }

    // -------------------------------------------------------------------------
    // ERC-918 Minting Entrypoint (4 Internal Phases)
    // -------------------------------------------------------------------------
    /// @notice Validates PoW solution bound to msg.sender, mints reward, updates epoch & difficulty.
    function mint(uint256 nonce, bytes32 challengeDigest) external override returns (bool success) {
        bytes32 digest = _hash(nonce, challengeNumber, msg.sender);
        require(digest == challengeDigest, "ERC918: digest mismatch");
        require(uint256(digest) <= miningTarget, "ERC918: digest exceeds target");
        require(solutionForChallenge[challengeNumber] == bytes32(0), "ERC918: duplicate solution");

        solutionForChallenge[challengeNumber] = digest;

        uint256 rewardAmount = _reward(msg.sender);
        _newEpoch();

        if (epochCount % BLOCKS_PER_READJUSTMENT == 0) {
            _adjustDifficulty();
        }

        emit Mint(msg.sender, rewardAmount, epochCount, challengeNumber);
        return true;
    }

    /// @dev Phase 1: hash — binds challengeNumber, msg.sender (anti-MiTM), and nonce.
    function _hash(
        uint256 nonce,
        bytes32 _challengeNumber,
        address minter
    ) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(_challengeNumber, minter, nonce));
    }

    /// @dev Phase 2: _reward — strictly conserves tokensMinted <= MAX_SUPPLY.
    function _reward(address minter) internal returns (uint256 rewardAmount) {
        rewardAmount = getMiningReward();
        require(rewardAmount > 0, "ERC918: mining complete");
        require(tokensMinted + rewardAmount <= MAX_SUPPLY, "ERC918: exceeds MAX_SUPPLY");

        tokensMinted += rewardAmount;
        balanceOf[minter] += rewardAmount;
        emit Transfer(address(0), minter, rewardAmount);

        if (tokensMinted >= maxSupplyForEra && rewardEra < MAX_REWARD_ERA) {
            rewardEra += 1;
            maxSupplyForEra = MAX_SUPPLY - (MAX_SUPPLY >> (rewardEra + 1));
        }
    }

    /// @dev Phase 3: _newEpoch — advances epoch and rotates challenge to recent block hash.
    function _newEpoch() internal {
        epochCount += 1;
        bytes32 prevBlockHash = blockhash(block.number > 0 ? block.number - 1 : 0);
        if (prevBlockHash == bytes32(0) || prevBlockHash == challengeNumber) {
            challengeNumber = keccak256(abi.encodePacked(prevBlockHash, challengeNumber, epochCount));
        } else {
            challengeNumber = prevBlockHash;
        }
    }

    /// @dev Phase 4: _adjustDifficulty — exact integer retarget clamped to [0.5x, 2x] target.
    function _adjustDifficulty() internal {
        uint256 elapsed = block.timestamp - latestDifficultyPeriodStarted;
        uint256 expected = BLOCKS_PER_READJUSTMENT * TARGET_SECONDS_PER_EPOCH;

        if (elapsed < expected / 2) {
            elapsed = expected / 2;
        } else if (elapsed > expected * 2) {
            elapsed = expected * 2;
        }

        uint256 newTarget = (miningTarget * elapsed) / expected;
        if (newTarget < MIN_TARGET) {
            newTarget = MIN_TARGET;
        } else if (newTarget > MAX_TARGET) {
            newTarget = MAX_TARGET;
        }

        miningTarget = newTarget;
        latestDifficultyPeriodStarted = block.timestamp;
    }

    // -------------------------------------------------------------------------
    // Minimal ERC-20 Functions
    // -------------------------------------------------------------------------
    function transfer(address to, uint256 value) external returns (bool) {
        require(to != address(0), "ERC20: zero address");
        uint256 bal = balanceOf[msg.sender];
        require(bal >= value, "ERC20: insufficient balance");
        unchecked {
            balanceOf[msg.sender] = bal - value;
            balanceOf[to] += value;
        }
        emit Transfer(msg.sender, to, value);
        return true;
    }

    function approve(address spender, uint256 value) external returns (bool) {
        allowance[msg.sender][spender] = value;
        emit Approval(msg.sender, spender, value);
        return true;
    }

    function transferFrom(address from, address to, uint256 value) external returns (bool) {
        require(to != address(0), "ERC20: zero address");
        uint256 allowed = allowance[from][msg.sender];
        require(allowed >= value, "ERC20: insufficient allowance");
        uint256 bal = balanceOf[from];
        require(bal >= value, "ERC20: insufficient balance");
        unchecked {
            allowance[from][msg.sender] = allowed - value;
            balanceOf[from] = bal - value;
            balanceOf[to] += value;
        }
        emit Transfer(from, to, value);
        return true;
    }
}
