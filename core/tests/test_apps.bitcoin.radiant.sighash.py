# flake8: noqa: F403,F405
from common import *  # isort:skip

from trezor import wire
from trezor.enums import InputScriptType, OutputScriptType
from trezor.messages import SignTx, TxInput, TxOutput

from apps.bitcoin.keychain import _allow_bitcoin_paths, _get_schemas_for_coin
from apps.bitcoin.sign_tx.radiant import RadiantSigHasher, _check_no_ref_opcodes
from apps.bitcoin.sign_tx.sig_hasher import BitcoinSigHasher
from apps.bitcoin.writers import get_tx_hash
from apps.common import coins


class TestRadiantSigHash(unittest.TestCase):
    """Verified against Radiant mainnet transaction

    915b3ef9272aa35f2336111daa5f95bef76074d8141c0d59c52977ec0a650058

    whose real signature validates against the digest asserted below, and does
    NOT validate against the same preimage with hashOutputHashes omitted.
    """

    # pylint: disable=C0301

    tx = SignTx(
        coin_name="Radiant",
        version=2,
        lock_time=454700,
        inputs_count=1,
        outputs_count=2,
    )

    pubkey = bytes.fromhex(
        "0245af0f10736608a52deee5971d2992cbd140610e3c3225ec71f44f3e0d14e41e"
    )

    inp1 = TxInput(
        address_n=[0],
        # Trezor expects the hash in reversed format
        prev_hash=bytes.fromhex(
            "2d30dd2788194a08a0f63bf00fd642d6812058bd608b03dc542ba64cea515f33"
        ),
        prev_index=1,
        amount=83683950000,
        script_type=InputScriptType.SPENDADDRESS,
        multisig=None,
        sequence=0xFFFFFFFE,
    )

    out1 = TxOutput(
        address="1M75T8By5NLqwFW6iMi9QqtTGvnAd97XBf",
        amount=100000,
        script_type=OutputScriptType.PAYTOADDRESS,
        multisig=None,
        address_n=[],
    )
    out1_script = bytes.fromhex("76a914dc88b9f989f632fd2c568c7b50c42f6927d956d988ac")

    out2 = TxOutput(
        address="13Qr4poGaTqEtXpR6eVyiDHZ8m57Jt3khe",
        amount=83681600000,
        script_type=OutputScriptType.PAYTOADDRESS,
        multisig=None,
        address_n=[],
    )
    out2_script = bytes.fromhex("76a9141a72c6e0bcc1da4dbd4706f8f2b02fb2d57b06ed88ac")

    SIGHASH_ALL_FORKID = 0x41

    def _hasher(self, cls):
        hasher = cls()
        hasher.add_input(self.inp1, b"")
        hasher.add_output(self.out1, self.out1_script)
        hasher.add_output(self.out2, self.out2_script)
        return hasher

    def test_prevouts(self):
        coin = coins.by_name(self.tx.coin_name)
        hasher = self._hasher(RadiantSigHasher)
        self.assertEqual(
            get_tx_hash(hasher.h_prevouts, double=coin.sign_hash_double).hex(),
            "03848732cb3e7357d835b813cf0abd91a53bc65b558e57e0a089b846800026df",
        )

    def test_sequence(self):
        coin = coins.by_name(self.tx.coin_name)
        hasher = self._hasher(RadiantSigHasher)
        self.assertEqual(
            get_tx_hash(hasher.h_sequences, double=coin.sign_hash_double).hex(),
            "18606b350cd8bf565266bc352f0caddcf01e8fa789dd8a15386327cf8cabe198",
        )

    def test_outputs(self):
        coin = coins.by_name(self.tx.coin_name)
        hasher = self._hasher(RadiantSigHasher)
        self.assertEqual(
            get_tx_hash(hasher.h_outputs, double=coin.sign_hash_double).hex(),
            "7aad0e7a125cd6201c8168f27e88a9f5f1a064dc3c75dcc4d20f6a0e603f5711",
        )

    def test_output_hashes(self):
        # the Radiant-specific commitment
        coin = coins.by_name(self.tx.coin_name)
        hasher = self._hasher(RadiantSigHasher)
        self.assertEqual(
            get_tx_hash(hasher.h_output_hashes, double=coin.sign_hash_double).hex(),
            "f5898a671e0556ad70dee36781d19f51481b37bbfacbc83b86cb16b370ecb994",
        )

    def test_preimage_hash(self):
        coin = coins.by_name(self.tx.coin_name)
        hasher = self._hasher(RadiantSigHasher)
        digest = hasher.hash143(
            self.inp1,
            [self.pubkey],
            1,
            self.tx,
            coin,
            self.SIGHASH_ALL_FORKID,
        )
        self.assertEqual(
            digest.hex(),
            "2d0a7466502aa793639f69220e3ff666bb9f3925781aea2396d6181e907679c4",
        )

    def test_differs_from_plain_bip143(self):
        # guards against the coin silently falling back to the BCH preimage
        coin = coins.by_name(self.tx.coin_name)
        args = ([self.pubkey], 1, self.tx, coin, self.SIGHASH_ALL_FORKID)
        radiant = self._hasher(RadiantSigHasher).hash143(self.inp1, *args)
        bch = self._hasher(BitcoinSigHasher).hash143(self.inp1, *args)
        self.assertNotEqual(radiant, bch)


class TestRadiantRefOpcodeGuard(unittest.TestCase):
    def test_accepts_plain_p2pkh(self):
        _check_no_ref_opcodes(
            bytes.fromhex("76a914dc88b9f989f632fd2c568c7b50c42f6927d956d988ac")
        )

    def test_accepts_p2sh(self):
        _check_no_ref_opcodes(
            bytes.fromhex("a914dc88b9f989f632fd2c568c7b50c42f6927d956d987")
        )

    def test_accepts_ref_opcode_bytes_inside_pushed_data(self):
        # every reference opcode value appears inside the 20-byte hash. A naive
        # byte scan would reject this; the walker must not.
        _check_no_ref_opcodes(
            bytes.fromhex("76a914d0d1d2d3d4d5d6d7d8aabbccddeeff001122334488ac")
        )

    def test_accepts_op_return(self):
        _check_no_ref_opcodes(bytes.fromhex("6a0401020304"))

    def test_rejects_pushinputref(self):
        # OP_PUSHINPUTREF (0xd0) followed by a 36-byte ref
        script = bytes.fromhex("d0") + bytes(36)
        with self.assertRaises(wire.DataError):
            _check_no_ref_opcodes(script)

    def test_rejects_pushinputrefsingleton(self):
        script = bytes.fromhex("d8") + bytes(36)
        with self.assertRaises(wire.DataError):
            _check_no_ref_opcodes(script)

    def test_rejects_truncated_push(self):
        # a push running past the end of the script could hide a ref opcode
        with self.assertRaises(wire.DataError):
            _check_no_ref_opcodes(bytes.fromhex("4c20aabb"))


class TestRadiantBitcoinPaths(unittest.TestCase):
    """RXD must not be usable on Bitcoin's coin_type paths.

    Its addresses are indistinguishable from Bitcoin's (version byte 0, no
    cashaddr), and message signing commits no fork id, so a message signed for
    Radiant on a Bitcoin path is a valid Bitcoin message signature.
    """

    def test_radiant_denied(self):
        self.assertFalse(_allow_bitcoin_paths(coins.by_name("Radiant")))

    def test_radiant_testnet_denied(self):
        self.assertFalse(_allow_bitcoin_paths(coins.by_name("Radiant Testnet")))

    def test_other_forkid_coins_unaffected(self):
        # Bcash is distinguishable through cashaddr; Bprivate has no cashaddr
        # but a distinct address_type. Both keep the allowance. Bgold would
        # qualify too, but it is not built for the Safe models.
        self.assertTrue(_allow_bitcoin_paths(coins.by_name("Bcash")))
        self.assertTrue(_allow_bitcoin_paths(coins.by_name("Bprivate")))

    def test_bitcoin_paths_absent_from_schemas(self):
        schemas = _get_schemas_for_coin(coins.by_name("Radiant"))
        # m/44'/0'/0'/0/0 must not validate against any Radiant schema
        btc_path = [H_(44), H_(0), H_(0), 0, 0]
        self.assertFalse(any(s.match(btc_path) for s in schemas))
        # the coin's own path must
        rxd_path = [H_(44), H_(512), H_(0), 0, 0]
        self.assertTrue(any(s.match(rxd_path) for s in schemas))


if __name__ == "__main__":
    unittest.main()
