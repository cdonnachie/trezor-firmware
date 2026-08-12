from typing import TYPE_CHECKING

from ..writers import (
    TX_HASH_SIZE,
    write_bytes_fixed,
    write_uint32,
    write_uint64,
)
from .bitcoinlike import Bitcoinlike
from .sig_hasher import BitcoinSigHasher

if TYPE_CHECKING:
    from buffer_types import AnyBytes
    from typing import Sequence

    from trezor.messages import PrevTx, SignTx, TxInput, TxOutput

    from apps.common import coininfo

    from .sig_hasher import SigHasher


_ZERO_HASH = bytes(TX_HASH_SIZE)

# Radiant reference opcodes. Their operands participate in the per-output
# summary committed to by hashOutputHashes, which we do not compute.
_OP_REF_FIRST = 0xD0  # OP_PUSHINPUTREF
_OP_REF_LAST = 0xD8  # OP_PUSHINPUTREFSINGLETON


def _check_no_ref_opcodes(script_pubkey: AnyBytes) -> None:
    """Reject outputs whose scriptPubKey carries Radiant reference opcodes.

    hashOutputHashes commits to the sorted set of OP_PUSHINPUTREF operands in
    every output. Collecting and sorting those on-device is not worth the
    memory, so we decline to sign such transactions rather than risk producing
    a digest that commits to the wrong reference set.

    The script is walked opcode-by-opcode -- a plain byte scan would trip over
    reference opcode values appearing inside pushed data, which happens
    routinely inside ordinary 20-byte address hashes.
    """
    from trezor import wire

    n = len(script_pubkey)
    i = 0
    while i < n:
        op = script_pubkey[i]
        i += 1
        if op < 0x4C:  # direct push of `op` bytes
            i += op
        elif op == 0x4C:  # OP_PUSHDATA1
            if i >= n:
                raise wire.DataError("Invalid output script")
            i += 1 + script_pubkey[i]
        elif op == 0x4D:  # OP_PUSHDATA2
            if i + 1 >= n:
                raise wire.DataError("Invalid output script")
            i += 2 + int.from_bytes(script_pubkey[i : i + 2], "little")
        elif op == 0x4E:  # OP_PUSHDATA4
            if i + 3 >= n:
                raise wire.DataError("Invalid output script")
            i += 4 + int.from_bytes(script_pubkey[i : i + 4], "little")
        elif _OP_REF_FIRST <= op <= _OP_REF_LAST:
            raise wire.DataError("Radiant reference outputs are not supported")

    if i != n:
        # a push ran past the end of the script
        raise wire.DataError("Invalid output script")


class RadiantSigHasher(BitcoinSigHasher):
    """BIP-0143 with Radiant's additional hashOutputHashes commitment.

    Radiant inserts a 32-byte hashOutputHashes between nSequence and
    hashOutputs. It is the double-SHA256 of, for every output:

        nValue            int64  little endian
        scriptPubKeyHash  double-SHA256 of the raw scriptPubKey (no length prefix)
        totalRefs         uint32 little endian
        refsHash          double-SHA256 of the sorted OP_PUSHINPUTREF operands,
                          or 32 zero bytes when the output carries none

    See SignatureHash() in Radiant's src/script/interpreter.cpp and
    GetHashOutputHashes() in src/primitives/transaction.h.
    """

    def __init__(self) -> None:
        from trezor.crypto.hashlib import sha256
        from trezor.utils import HashWriter

        super().__init__()
        self.h_output_hashes = HashWriter(sha256())

    def add_output(self, txo: TxOutput, script_pubkey: AnyBytes) -> None:
        from trezor.crypto.hashlib import sha256

        super().add_output(txo, script_pubkey)

        _check_no_ref_opcodes(script_pubkey)

        w = self.h_output_hashes
        write_uint64(w, txo.amount)
        write_bytes_fixed(
            w, sha256(sha256(script_pubkey).digest()).digest(), TX_HASH_SIZE
        )
        # No reference opcodes are permitted above, so the output always
        # summarises as zero refs with an all-zero refsHash.
        write_uint32(w, 0)
        write_bytes_fixed(w, _ZERO_HASH, TX_HASH_SIZE)

    def hash143(
        self,
        txi: TxInput,
        public_keys: Sequence[AnyBytes],
        threshold: int,
        tx: SignTx | PrevTx,
        coin: coininfo.CoinInfo,
        hash_type: int,
    ) -> bytes:
        from trezor.crypto.hashlib import sha256
        from trezor.utils import HashWriter

        from .. import scripts
        from ..writers import get_tx_hash, write_bytes_reversed

        h_preimage = HashWriter(sha256())

        # nVersion
        write_uint32(h_preimage, tx.version)

        # hashPrevouts
        prevouts_hash = get_tx_hash(self.h_prevouts, double=coin.sign_hash_double)
        write_bytes_fixed(h_preimage, prevouts_hash, TX_HASH_SIZE)

        # hashSequence
        sequence_hash = get_tx_hash(self.h_sequences, double=coin.sign_hash_double)
        write_bytes_fixed(h_preimage, sequence_hash, TX_HASH_SIZE)

        # outpoint
        write_bytes_reversed(h_preimage, txi.prev_hash, TX_HASH_SIZE)
        write_uint32(h_preimage, txi.prev_index)

        # scriptCode
        scripts.write_bip143_script_code_prefixed(
            h_preimage, txi, public_keys, threshold, coin
        )

        # amount
        write_uint64(h_preimage, txi.amount)

        # nSequence
        write_uint32(h_preimage, txi.sequence)

        # hashOutputHashes -- Radiant only
        output_hashes_hash = get_tx_hash(
            self.h_output_hashes, double=coin.sign_hash_double
        )
        write_bytes_fixed(h_preimage, output_hashes_hash, TX_HASH_SIZE)

        # hashOutputs
        outputs_hash = get_tx_hash(self.h_outputs, double=coin.sign_hash_double)
        write_bytes_fixed(h_preimage, outputs_hash, TX_HASH_SIZE)

        # nLockTime
        write_uint32(h_preimage, tx.lock_time)

        # nHashType
        write_uint32(h_preimage, hash_type)

        return get_tx_hash(h_preimage, double=coin.sign_hash_double)


class Radiant(Bitcoinlike):
    def create_sig_hasher(self, tx: SignTx | PrevTx) -> SigHasher:
        return RadiantSigHasher()
