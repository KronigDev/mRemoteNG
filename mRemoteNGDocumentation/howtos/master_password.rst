*****************************************
Master Password and Encrypted Connections
*****************************************
.. versionadded:: v1.78.2

What is protected
-----------------

The connections file (``confCons.xml``) is always encrypted as a whole under a **master password**:

- AES-256-GCM, with a key derived from the master password by PBKDF2-HMAC-SHA256 with 600 000 iterations
  and a random salt. The key is derived once when the file is opened.
- Every stored password inside is encrypted once more with the same key.
- Nothing in the file can be read without the master password. There is no built-in or default key any more.

The same file works on every PC where you know the master password, so it can live on a network share,
in a synced folder or on a USB stick.

Setting the master password
---------------------------

- **New file:** mRemoteNG asks for a master password before the file is created.
- **File from an older version:** when it is opened, mRemoteNG asks for a new master password and saves the
  file in the new format (3.0) at once. If the file already had a strong password, that password is kept
  and you are not asked.
- A master password must be at least 12 characters long and not easy to guess (a passphrase of several
  words works well).
- **Change it:** *File → Change master password...*. It cannot be switched off.

Remember on this PC
-------------------

The master password dialog has a **Remember on this PC** checkbox. When it is ticked, the key of this file is
stored for your Windows user on this PC, protected with Windows DPAPI, and mRemoteNG does not ask again on this
PC. The file itself does not depend on it: on any other PC you are asked for the master password as usual.

To remove all remembered master passwords from a PC: *Options → Security → Forget remembered master passwords
on this PC*.

Backups and old copies
----------------------

When a file is moved to the new format, its rolling backups and ``.vX.Y.bak`` copies are encrypted under the new
master password as well, as far as they can be opened without asking (the old default key, the password the file
had, or DPAPI on this PC). Backups that cannot be opened are listed in the Notifications panel; delete them if you
do not need them. Files in format 3.0 cannot be opened by older versions of mRemoteNG.

SQL Server and MySQL
--------------------

Connections stored in a database are encrypted under the master password in the same way. The database keeps
only the information needed to check the master password, never the password itself.

Other secrets
-------------

- Passwords kept in the options (SQL server, update proxy, default credentials, default connection) are protected
  with DPAPI for the current Windows user. On another PC they read as empty and have to be entered again.
- CSV exports contain passwords in plain text; the export asks before it includes them.
- PowerShell connections never pass the password in clear on the command line.
- External tools can receive the password in the environment variable ``MRNG_PASSWORD`` instead of ``%PASSWORD%``
  on the command line.
