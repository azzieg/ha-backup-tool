# Decrypt and decompress Home Assistant backups

## Why?

[Home Assistant](https://www.home-assistant.io) backups are are [tar](https://en.wikipedia.org/wiki/Tar_(computing)) archive files containing subarchives for various components and add-ons. Those subarchives are compressed and, since Home Assistant [2025.1](https://www.home-assistant.io/blog/2025/01/03/release-20251/), also forcefully encrypted.

While Home Assistant is a great home automation tool, the choice to use a custom archive format and custom encryption is just a horrible idea. You end up with [broken padding](https://github.com/pvizeli/securetar/issues/19) in your backups and users unable to [recover files](https://community.home-assistant.io/t/decryption-tool-for-backups-and-option-to-not-encrypt-backups/821719) from the backup using standard tools. Furthermore, [not giving users control](https://github.com/home-assistant/core/issues/134734) over compression and encryption makes integration with real backup systems and implementing a sane [backup strategy](https://docs.borgbase.com/strategy) difficult.

Modern backup systems like [Borg Backup](https://borgbackup.org/) can deduplicate, compress and encrypt the data. Instead, the ad-hoc Home Assistant backup solution generates blobs that waste your throughput and storage. This makes an [offsite backup](https://www.borgbase.com) or frequent snapshotting with long history difficult. Also, when those backup archives cannot be opened and analyzed using standard tools, partial recovery, backup validation or manual recovery are impossible.

Let's fix it!

## How?

Download the [script](https://raw.githubusercontent.com/azzieg/borgify-ha-backup/main/borgify-ha-backup.py), make it executable and run it. It was tested on Mac, Linux, and Windows.

```
./borgify-ha-backup.py -i automatic_backup_2026_7_2.tar -o decrypted_backup_2026_7_2.tar
```

The tool will ask you for your encryption key. You can also specify it via ```-p YOUR-ENCR-YPIO-NKEY-FROM-SETT-INGS```.

Requires Python 3.10+ and the official `securetar` library (supporting SecureTar v1, v2, and v3):

```
pip3 install securetar
```

You can validate that the produced tar archive (and other archives embedded in it) open in standard tools.

If you want to keep subarchives compressed as `.tar.gz` (exact Home Assistant unencrypted backup format):
```
./borgify-ha-backup.py -i automatic_backup.tar -o decrypted_backup.tar -c -p KEY
```

Or extract the contents directly to a directory:
```
./borgify-ha-backup.py -i automatic_backup.tar -x ./extracted -p KEY
```

If you're lucky, you might even be able to use the standard Home Assistant mechanism to recover from the resulting archive. That's one of the project goals, but as for anything here - no guarantees.

## NAS integration

Is your Home Assistant uploading backups to a NAS? Is your NAS Linux based? If so, consider running something like:

```
inotifywait -mqe close_write --format %f ~hass/backup/encrypted) | xargs -i \
./borgify-ha-backup.py -i ha-backup/encrypted/'{}' -o ha-backup/'{}' -D -p YOUR-ENCR-YPIO-NKEY-FROM-SETT-INGS
```

This would monitor ```~hass/backup/encrypted``` for uploaded backups, automatically decrypt and decompress them into ```~hass/backup``` and remove the encrypted original.

## Further reading

Run ```./borgify-ha-backup.py -h``` to see all available options.

Read the comments in the [source code](https://github.com/azzieg/borgify-ha-backup/blob/main/borgify-ha-backup.py) or the source code itself to learn more about Home Assistant backup format horrors ;-)

## Related projects

* https://github.com/sabeechen/decrypt-ha-backup - this tool did not work for me, but I learned a lot from it.
* https://github.com/cogneato/ha-decrypt-backup-tool - this worked for me, but I wanted something that just converts the archive.
