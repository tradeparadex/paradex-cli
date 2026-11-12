import os
from unittest.mock import MagicMock, patch

import pytest
from starknet_py.hash.utils import compute_hash_on_elements, message_signature
from typer.testing import CliRunner

from paradex_cli import app
from paradex_cli.subkeys import (
    _to_int,
    build_evm_register_payload,
    build_register_payload,
    build_registration_signature,
    eth_address_from_private_key,
    evm_onboard_and_auth,
    evm_siwe_defaults,
    evm_uncompressed_pubkey,
    SIWE_SUBKEY_STATEMENT_PREFIX,
)

# Throwaway EVM key (anvil dev key #1) — test fixtures only, never funded.
EVM_KEY = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"

runner = CliRunner()

ACCOUNT = "0x123"
KEY = "0x456"
SUBKEY = "0x789"


@pytest.fixture(scope="function")
def setup_env_vars():
    os.environ["PARADEX_ACCOUNT_ADDRESS"] = ACCOUNT
    os.environ["PARADEX_ACCOUNT_KEY"] = KEY
    yield
    os.environ.pop("PARADEX_ACCOUNT_ADDRESS")
    os.environ.pop("PARADEX_ACCOUNT_KEY")


# --- _to_int ---------------------------------------------------------------


def test_to_int_hex():
    assert _to_int("0x1a") == 26


def test_to_int_decimal_string():
    assert _to_int("26") == 26


def test_to_int_passthrough():
    assert _to_int(26) == 26


# --- signing / payload (pure) ----------------------------------------------


def test_registration_signature_matches_backend_hash():
    ts, expiry = 1_700_000_000, 1_700_000_300
    priv = int(KEY, 16)
    sig = build_registration_signature(ACCOUNT, SUBKEY, priv, ts, expiry)

    # Independently reconstruct the hash the backend verifies and check [r, s].
    expected_hash = compute_hash_on_elements(
        [int(ACCOUNT, 16), int(SUBKEY, 16), ts, expiry]
    )
    r, s = message_signature(expected_hash, priv)
    assert sig == [hex(r), hex(s)]


def test_register_payload_unsigned():
    payload = build_register_payload(SUBKEY, "bot")
    assert payload == {"public_key": SUBKEY, "name": "bot", "state": "active"}
    assert "signature" not in payload


def test_register_payload_signed_includes_window():
    payload = build_register_payload(
        SUBKEY,
        "bot",
        account_address=ACCOUNT,
        private_key=int(KEY, 16),
        sign=True,
        now=1_700_000_000,
        validity_seconds=300,
    )
    assert payload["public_key"] == SUBKEY
    assert payload["signature_timestamp"] == 1_700_000_000
    assert payload["signature_expiry"] == 1_700_000_300
    assert len(payload["signature"]) == 2


def test_register_payload_signed_requires_credentials():
    with pytest.raises(ValueError):
        build_register_payload(SUBKEY, "bot", sign=True)


# --- EVM (SIWE) registration ----------------------------------------------


def test_evm_siwe_defaults_known_envs():
    assert evm_siwe_defaults("testnet") == ("app.testnet.paradex.trade", 11155111)
    assert evm_siwe_defaults("nightly") == ("app.nightly.paradex.trade", 11155111)
    assert evm_siwe_defaults("prod") == ("app.paradex.trade", 1)


def test_evm_siwe_defaults_unknown_env_raises():
    with pytest.raises(ValueError):
        evm_siwe_defaults("local")


def test_build_evm_register_payload_fields():
    payload = build_evm_register_payload(
        SUBKEY,
        "bot",
        eth_private_key=EVM_KEY,
        siwe_domain="app.testnet.paradex.trade",
        chain_id=11155111,
        nonce="abcdef0123456789",
    )
    assert payload["public_key"] == SUBKEY
    assert payload["state"] == "active"
    # EVM auth uses SIWE fields, NOT the stark-curve signature fields.
    assert "siwe_message" in payload and "evm_signature" in payload
    assert "signature" not in payload
    # 65-byte personal_sign signature.
    assert len(bytes.fromhex(payload["evm_signature"][2:])) == 65


def test_build_evm_register_payload_statement_binds_lowercased_subkey():
    mixed = "0xABCdef123"
    payload = build_evm_register_payload(
        mixed,
        "bot",
        eth_private_key=EVM_KEY,
        siwe_domain="app.testnet.paradex.trade",
        chain_id=11155111,
        nonce="abcdef0123456789",
    )
    assert SIWE_SUBKEY_STATEMENT_PREFIX + mixed.lower() in payload["siwe_message"]


def test_evm_register_signature_recovers_to_account_address():
    """The SIWE signature must recover to the account's Ethereum address —
    the exact check the backend's verifyRegisterSubkeySignatureEvm performs."""
    from siwe import SiweMessage

    payload = build_evm_register_payload(
        SUBKEY,
        "bot",
        eth_private_key=EVM_KEY,
        siwe_domain="app.testnet.paradex.trade",
        chain_id=11155111,
        nonce="abcdef0123456789",
    )
    msg = SiweMessage.from_message(payload["siwe_message"])
    # raises siwe.VerificationError if the signature does not recover to address
    msg.verify(payload["evm_signature"])
    assert msg.address == eth_address_from_private_key(EVM_KEY)


def test_evm_uncompressed_pubkey_format():
    pub = evm_uncompressed_pubkey(EVM_KEY)
    assert pub.startswith("0x04")
    assert len(pub) == 2 + 2 + 128  # 0x + 04 + 128 hex


def test_evm_onboard_and_auth_flow():
    """Onboard+auth uses GET /onboarding, POST /v2/onboarding (when not
    existing), then POST /v2/auth, returning the address + jwt."""
    posts = []

    def http_get(path, params):
        assert path == "onboarding"
        assert params["account_signer_type"] == "eip191"
        return {"address": "0xparadex", "exists": False}

    def http_post(path, headers, json_body):
        posts.append((path, headers, json_body))
        # every call must carry the SIWE auth headers
        assert set(["PARADEX-STARKNET-ACCOUNT", "PARADEX-EVM-SIGNATURE", "PARADEX-SIWE-MESSAGE"]).issubset(headers)
        if path == "v2/auth":
            return {"jwt_token": "JWT123"}
        return {}

    addr, jwt = evm_onboard_and_auth(
        http_post, http_get, EVM_KEY, "app.testnet.paradex.trade", 11155111
    )
    assert addr == "0xparadex"
    assert jwt == "JWT123"
    paths = [p[0] for p in posts]
    assert paths == ["v2/onboarding", "v2/auth"]


def test_evm_onboard_and_auth_skips_onboarding_when_exists():
    posts = []

    def http_get(path, params):
        return {"address": "0xparadex", "exists": True}

    def http_post(path, headers, json_body):
        posts.append(path)
        return {"jwt_token": "JWT"} if path == "v2/auth" else {}

    evm_onboard_and_auth(http_post, http_get, EVM_KEY, "app.testnet.paradex.trade", 11155111)
    # already onboarded -> only auth, no onboarding POST
    assert posts == ["v2/auth"]


def test_evm_onboard_and_auth_targets_vault_operator():
    """target_address authenticates AS the operator: no GET /onboarding, no
    onboarding POST (operators are onboarded by vault creation), and the SIWE
    auth headers name the operator while the signature stays the owner key's."""
    posts = []

    def http_get(path, params):
        raise AssertionError("GET /onboarding must not be called for an operator target")

    def http_post(path, headers, json_body):
        posts.append((path, headers))
        assert path == "v2/auth", "only auth may be posted for an operator target"
        return {"jwt_token": "OPJWT"}

    addr, jwt = evm_onboard_and_auth(
        http_post,
        http_get,
        EVM_KEY,
        "app.testnet.paradex.trade",
        11155111,
        target_address="0xoperator",
    )
    assert addr == "0xoperator"
    assert jwt == "OPJWT"
    _, headers = posts[0]
    assert headers["PARADEX-STARKNET-ACCOUNT"] == "0xoperator"
    # SIWE message is still signed by (and names) the owner's eth address.
    import base64 as _b64

    siwe = _b64.b64decode(headers["PARADEX-SIWE-MESSAGE"]).decode()
    assert eth_address_from_private_key(EVM_KEY) in siwe


# --- _evm_authed_paradex routing --------------------------------------------


def test_evm_authed_paradex_uses_sdk_for_standard_envs(setup_env_vars):
    """No SIWE overrides on a standard env -> the SDK's ParadexEvm carries the
    whole v2 flow (onboarding-if-needed, auth, operator targeting, refresh)."""
    from paradex_cli.main import _evm_authed_paradex

    with patch("paradex_cli.main.ParadexEvm") as mock_pevm:
        client = _evm_authed_paradex(
            "testnet", EVM_KEY, None, None, vault_operator_address="0xoperator"
        )

    assert client is mock_pevm.return_value
    _, kwargs = mock_pevm.call_args
    assert kwargs["env"] == "testnet"
    assert kwargs["evm_address"] == eth_address_from_private_key(EVM_KEY)
    assert kwargs["evm_private_key"] == EVM_KEY
    assert kwargs["ws_enabled"] is False
    assert kwargs["server_derive_address"] is True
    assert kwargs["vault_operator_address"] == "0xoperator"


def test_evm_authed_paradex_overrides_keep_cli_flow(setup_env_vars):
    """A custom --siwe-domain keeps the CLI's own v2 flow (ParadexEvm hardcodes
    per-env SIWE domains) and injects the JWT via set_token."""
    from paradex_cli.main import _evm_authed_paradex

    with (
        patch("paradex_cli.main.ParadexEvm") as mock_pevm,
        patch("paradex_cli.main.Paradex") as mock_paradex,
        patch("paradex_cli.main.evm_onboard_and_auth", return_value=("0xacct", "jwt-1")) as mock_flow,
    ):
        mock_paradex.return_value.api_client.api_url = "https://api.example.dev/v1"
        client = _evm_authed_paradex(
            "testnet", EVM_KEY, "custom.example.dev", None, vault_operator_address="0xoperator"
        )

    mock_pevm.assert_not_called()
    assert client is mock_paradex.return_value
    args, kwargs = mock_flow.call_args
    assert args[3] == "custom.example.dev"  # siwe_domain
    assert args[4] == 11155111  # chain id defaulted per-env
    assert kwargs["target_address"] == "0xoperator"
    client.api_client.set_token.assert_called_once_with("jwt-1")


def test_evm_authed_paradex_unknown_env_requires_overrides(setup_env_vars):
    """An env without SIWE defaults must ask for --siwe-domain/--chain-id, not
    fall into the SDK (whose env validation would give a confusing error)."""
    from paradex_cli.main import _evm_authed_paradex

    with pytest.raises(ValueError, match="siwe-domain"):
        _evm_authed_paradex("local", EVM_KEY, None, None)


# --- CLI commands (smoke) --------------------------------------------------


def _mock_authed_paradex():
    pclient = MagicMock()
    pclient.api_client.api_url = "https://api.testnet.paradex.trade/v1"
    pclient.api_client.post = MagicMock(return_value={})
    pclient.api_client.get = MagicMock(return_value={"results": []})
    pclient.api_client.delete = MagicMock(return_value={"public_key": SUBKEY})
    pclient.api_client.put = MagicMock(return_value={})
    return pclient


def _assert_starknet_account_kwargs(mock_account):
    """The account is built at PARADEX_ACCOUNT_ADDRESS with kwargs ParadexAccount accepts."""
    import inspect

    from paradex_py.account.account import ParadexAccount as RealParadexAccount

    valid = set(inspect.signature(RealParadexAccount.__init__).parameters) - {"self"}
    mock_account.assert_called_once()
    _, kwargs = mock_account.call_args
    assert set(kwargs).issubset(valid), f"ParadexAccount called with unknown kwargs: {set(kwargs) - valid}"
    # Passed explicitly: without it ParadexAccount derives the legacy proxy-class address.
    assert kwargs["l2_address"] == ACCOUNT
    assert kwargs["l2_private_key"] == KEY
    assert kwargs["is_onboarded"] is True


def test_authed_paradex_uses_valid_constructor_kwargs(setup_env_vars):
    """Guard against passing kwargs Paradex.__init__ doesn't accept.

    The command tests patch _authed_paradex wholesale, so they never exercise
    the real Paradex(...) call; this test does, with Paradex mocked.
    """
    import inspect

    from paradex_py.paradex import Paradex as RealParadex

    import paradex_cli.main as main

    valid_params = set(inspect.signature(RealParadex.__init__).parameters) - {"self"}

    with (
        patch("paradex_cli.main.Paradex") as mock_paradex,
        patch("paradex_cli.main.ParadexAccount") as mock_account,
    ):
        client = main._authed_paradex("testnet")

    assert mock_paradex.call_count == 1
    _, kwargs = mock_paradex.call_args
    assert set(kwargs).issubset(valid_params), (
        f"Paradex called with unknown kwargs: {set(kwargs) - valid_params}"
    )
    assert kwargs["env"] == "testnet"

    _assert_starknet_account_kwargs(mock_account)
    # Paradex.init_account derives the address itself; the CLI must not use it.
    client.init_account.assert_not_called()
    # Auth runs on the api_client with the account at PARADEX_ACCOUNT_ADDRESS,
    # leaving a JWT for the private subkey endpoints.
    assert client.account is mock_account.return_value
    client.api_client.init_account.assert_called_once_with(mock_account.return_value)


def test_onchain_account_starknet_uses_account_address(setup_env_vars):
    """Without an L1 key the on-chain account is the Starknet account at
    PARADEX_ACCOUNT_ADDRESS, not the legacy address derived from the key."""
    import paradex_cli.main as main

    with (
        patch("paradex_cli.main.Paradex") as mock_paradex,
        patch("paradex_cli.main.ParadexAccount") as mock_account,
        patch("paradex_cli.main.ParadexEvm") as mock_pevm,
    ):
        account = main._onchain_account("testnet")

    mock_pevm.assert_not_called()
    assert account is mock_account.return_value
    _assert_starknet_account_kwargs(mock_account)
    assert mock_account.call_args.kwargs["config"] is mock_paradex.return_value.config


def test_starknet_account_address_is_used_as_given(setup_env_vars):
    """With the real ParadexAccount, the address is PARADEX_ACCOUNT_ADDRESS
    even though the key's legacy proxy-class address differs."""
    import paradex_cli.main as main
    from paradex_py.account.utils import derive_l2_address_starknet

    config = MagicMock()
    config.l1_chain_id = "11155111"
    config.starknet_chain_id = "PRIVATE_SN_POTC_SEPOLIA"
    config.starknet_fullnode_rpc_url = "https://rpc.example.invalid"
    config.paraclear_account_hash = "0x1"
    config.paraclear_account_proxy_hash = "0x2"
    pclient = MagicMock()
    pclient.config = config

    account = main._starknet_account(pclient)

    assert account.l2_address == int(ACCOUNT, 16)
    assert account.l2_address != derive_l2_address_starknet(config, account.l2_public_key)


def test_register_subkey_command(setup_env_vars):
    pclient = _mock_authed_paradex()
    with patch("paradex_cli.main._authed_paradex", return_value=pclient):
        result = runner.invoke(
            app, ["register-subkey", SUBKEY, "--name", "bot", "--env", "testnet"]
        )
    assert result.exit_code == 0, result.output
    pclient.api_client.post.assert_called_once()
    _, kwargs = pclient.api_client.post.call_args
    assert kwargs["path"] == "account/keys/subkeys"
    assert kwargs["payload"]["public_key"] == SUBKEY
    # default --no-sign → no signature attached
    assert "signature" not in kwargs["payload"]


def test_register_subkey_command_signed(setup_env_vars):
    pclient = _mock_authed_paradex()
    with patch("paradex_cli.main._authed_paradex", return_value=pclient):
        result = runner.invoke(
            app,
            ["register-subkey", SUBKEY, "--name", "bot", "--sign", "--env", "testnet"],
        )
    assert result.exit_code == 0, result.output
    _, kwargs = pclient.api_client.post.call_args
    assert "signature" in kwargs["payload"]
    assert kwargs["payload"]["signature_timestamp"] > 0


def test_register_subkey_command_evm_l1_key(setup_env_vars):
    pclient = _mock_authed_paradex()
    # EVM path authenticates via _evm_authed_paradex (v2 SIWE), not the stark flow.
    with patch("paradex_cli.main._evm_authed_paradex", return_value=pclient) as mock_evm_auth:
        result = runner.invoke(
            app,
            [
                "register-subkey",
                SUBKEY,
                "--name",
                "evm-bot",
                "--l1-key",
                EVM_KEY,
                "--env",
                "testnet",
            ],
        )
    assert result.exit_code == 0, result.output
    mock_evm_auth.assert_called_once()
    _, kwargs = pclient.api_client.post.call_args
    payload = kwargs["payload"]
    # EVM path: SIWE fields present, stark signature absent.
    assert "siwe_message" in payload and "evm_signature" in payload
    assert "signature" not in payload


def test_register_subkey_command_vault_operator(setup_env_vars):
    pclient = _mock_authed_paradex()
    with patch("paradex_cli.main._evm_authed_paradex", return_value=pclient) as mock_evm_auth:
        result = runner.invoke(
            app,
            [
                "register-subkey",
                SUBKEY,
                "--name",
                "vault-bot",
                "--l1-key",
                EVM_KEY,
                "--vault-operator-address",
                "0xoperator",
                "--env",
                "testnet",
            ],
        )
    assert result.exit_code == 0, result.output
    # The operator address is threaded through to the SIWE auth as the target.
    args, _ = mock_evm_auth.call_args
    assert args[-1] == "0xoperator"


def _plain_cli_output(output: str) -> str:
    """Strip ANSI escapes and rich box-drawing, collapse whitespace.

    Depending on the installed rich/typer versions, usage errors render either
    as plain text or inside an ANSI-colored panel with line wrapping — assert
    on normalized text so the test passes under both."""
    import re

    no_ansi = re.sub(r"\x1b\[[0-9;]*m", "", output)
    no_box = re.sub(r"[│╭╮╰╯─]", " ", no_ansi)
    return " ".join(no_box.split())


def test_vault_operator_address_requires_l1_key(setup_env_vars):
    result = runner.invoke(
        app,
        [
            "register-subkey",
            SUBKEY,
            "--name",
            "vault-bot",
            "--vault-operator-address",
            "0xoperator",
            "--env",
            "testnet",
        ],
    )
    assert result.exit_code != 0
    assert "requires --l1-key" in _plain_cli_output(result.output)


def test_list_subkeys_command(setup_env_vars):
    pclient = _mock_authed_paradex()
    with patch("paradex_cli.main._authed_paradex", return_value=pclient):
        result = runner.invoke(app, ["list-subkeys", "--with-revoked", "--env", "testnet"])
    assert result.exit_code == 0, result.output
    _, kwargs = pclient.api_client.get.call_args
    assert kwargs["path"] == "account/keys/subkeys"
    assert kwargs["params"] == {"with_revoked": "true"}


def test_list_subkeys_command_without_revoked(setup_env_vars):
    pclient = _mock_authed_paradex()
    with patch("paradex_cli.main._authed_paradex", return_value=pclient):
        result = runner.invoke(app, ["list-subkeys", "--env", "testnet"])
    assert result.exit_code == 0, result.output
    _, kwargs = pclient.api_client.get.call_args
    # default (no --with-revoked) sends no params
    assert kwargs["params"] is None


def test_get_subkey_command(setup_env_vars):
    pclient = _mock_authed_paradex()
    with patch("paradex_cli.main._authed_paradex", return_value=pclient):
        result = runner.invoke(app, ["get-subkey", SUBKEY, "--env", "testnet"])
    assert result.exit_code == 0, result.output
    _, kwargs = pclient.api_client.get.call_args
    assert kwargs["path"] == f"account/keys/subkeys/{SUBKEY}"


def test_revoke_subkey_command(setup_env_vars):
    pclient = _mock_authed_paradex()
    with patch("paradex_cli.main._authed_paradex", return_value=pclient):
        result = runner.invoke(app, ["revoke-subkey", SUBKEY, "--env", "testnet"])
    assert result.exit_code == 0, result.output
    _, kwargs = pclient.api_client.delete.call_args
    assert kwargs["path"] == f"account/keys/subkeys/{SUBKEY}"


def test_update_subkey_allowed_cidrs_command(setup_env_vars):
    pclient = _mock_authed_paradex()
    with patch("paradex_cli.main._authed_paradex", return_value=pclient):
        result = runner.invoke(
            app,
            [
                "update-subkey-allowed-cidrs",
                SUBKEY,
                "--cidr",
                "203.0.113.0/24",
                "--cidr",
                "198.51.100.42/32",
                "--env",
                "testnet",
            ],
        )
    assert result.exit_code == 0, result.output
    _, kwargs = pclient.api_client.put.call_args
    assert kwargs["path"] == f"account/keys/subkeys/{SUBKEY}/allowed-cidrs"
    assert kwargs["payload"] == {
        "allowed_cidrs": ["203.0.113.0/24", "198.51.100.42/32"]
    }


def test_update_subkey_allowed_cidrs_clear(setup_env_vars):
    pclient = _mock_authed_paradex()
    with patch("paradex_cli.main._authed_paradex", return_value=pclient):
        result = runner.invoke(
            app, ["update-subkey-allowed-cidrs", SUBKEY, "--env", "testnet"]
        )
    assert result.exit_code == 0, result.output
    _, kwargs = pclient.api_client.put.call_args
    assert kwargs["payload"] == {"allowed_cidrs": []}
