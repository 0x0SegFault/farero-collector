// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.crypto

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Test
import java.nio.ByteBuffer

/**
 * The backup file format: password round trip, and every way a file can be wrong. Uses
 * 10 000 PBKDF2 rounds (the lowest the reader accepts) so the tests stay fast; real
 * backups use 600 000.
 */
class BackupCryptoTest {

    private val plain = "{\"format\":1,\"note\":\"backup body\"}".toByteArray()
    private val fast = 10_000
    private fun pw(s: String = "correct horse battery") = s.toCharArray()

    @Test fun roundTripWithTheRightPassword() {
        val blob = BackupCrypto.encrypt(plain, pw(), fast)
        assertArrayEquals(plain, BackupCrypto.decrypt(blob, pw()))
    }

    @Test fun samePlaintextGivesDifferentFiles() {
        // Fresh salt and IV each time: two backups of the same data must not look alike.
        val a = BackupCrypto.encrypt(plain, pw(), fast)
        val b = BackupCrypto.encrypt(plain, pw(), fast)
        assertFalse(a.contentEquals(b))
    }

    @Test(expected = WrongPasswordException::class)
    fun wrongPasswordIsRefused() {
        BackupCrypto.decrypt(BackupCrypto.encrypt(plain, pw(), fast), pw("wrong password!!"))
    }

    @Test(expected = WrongPasswordException::class)
    fun changedCiphertextIsRefused() {
        val blob = BackupCrypto.encrypt(plain, pw(), fast)
        blob[blob.size - 1] = (blob[blob.size - 1].toInt() xor 0x01).toByte() // GCM tag no longer matches
        BackupCrypto.decrypt(blob, pw())
    }

    @Test(expected = NotABackupException::class)
    fun otherFileIsNotABackup() {
        BackupCrypto.decrypt("PK\u0003\u0004 just a zip file, not Farero".toByteArray(), pw())
    }

    @Test(expected = NotABackupException::class)
    fun tooShortFileIsNotABackup() {
        BackupCrypto.decrypt("FARERO-EXPORT-1\n".toByteArray(), pw())
    }

    @Test(expected = NotABackupException::class)
    fun absurdRoundCountIsRefusedBeforeAnyWork() {
        // A crafted file must not make the phone run billions of PBKDF2 rounds.
        val blob = BackupCrypto.encrypt(plain, pw(), fast)
        val magic = "FARERO-EXPORT-1\n".toByteArray().size
        ByteBuffer.wrap(blob).putInt(magic, 2_000_000_000)
        BackupCrypto.decrypt(blob, pw())
    }
}
