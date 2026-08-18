#!/usr/bin/env python3
"""
Decrypts and decompresses Home Assistant backups, so you can deduplicate, compress and encrypt them 
using your favourite backup solution. Don't reinvent the wheel.
"""

import argparse
import getpass
import gzip
import io
import json
import os
import shutil
import sys
import tarfile
import tempfile
import time

try:
  import securetar
  from securetar import InvalidPasswordError, SecureTarError, SecureTarArchive
except ImportError:
  print("Error: The 'securetar' library is required. Install it using:", file=sys.stderr)
  print("  pip install securetar", file=sys.stderr)
  sys.exit(1)

DESCRIPTION = '''
Decrypts and decompresses Home Assistant backups, so you can deduplicate, compress and encrypt them 
using your favourite backup solution. Don't reinvent the wheel.
'''
EPILOG = '''
If you're looking for a deduplicating backup with compression and encryption support, consider
https://borgbackup.org/
'''


class ProgressReader:
  """Wraps a stream to display progress and transfer speed during reading."""

  def __init__(self, stream, total_size=None, name="Processing"):
    self.stream = stream
    self.total_size = total_size
    self.name = name
    self.bytes_read = 0
    self.start_time = time.time()
    self.last_print = 0

  def read(self, size=-1):
    data = self.stream.read(size)
    if data:
      self.bytes_read += len(data)
      now = time.time()
      if now - self.last_print >= 0.2 or (self.total_size and self.bytes_read >= self.total_size):
        self.last_print = now
        elapsed = now - self.start_time
        speed = (self.bytes_read / (1024 * 1024)) / elapsed if elapsed > 0 else 0
        mb_read = self.bytes_read / (1024 * 1024)
        if self.total_size and self.total_size > 0:
          pct = (self.bytes_read / self.total_size) * 100
          mb_total = self.total_size / (1024 * 1024)
          sys.stdout.write(f"\r  -> {self.name}: {pct:5.1f}% [{mb_read:.1f} MB / {mb_total:.1f} MB] ({speed:.1f} MB/s)")
        else:
          sys.stdout.write(f"\r  -> {self.name}: [{mb_read:.1f} MB] ({speed:.1f} MB/s)")
        sys.stdout.flush()
    return data


def parse_args():
  parser = argparse.ArgumentParser(description=DESCRIPTION, epilog=EPILOG)
  parser.add_argument('-i', '--input', metavar='IN_TAR', type=argparse.FileType('rb'),
                      help='encrypted backup archive to decrypt, required', required=True)
  parser.add_argument('-o', '--output', metavar='OUT_TAR', type=argparse.FileType('wb'),
                      help='decrypted backup archive to write, required unless -R is used')
  parser.add_argument('-p', '--password', metavar='KEY',
                      help='encryption key, typically YOUR-ENCR-YPIO-NKEY-FROM-SETT-INGS')
  parser.add_argument('-l', '--list', action='store_true', help='print processed archive entities')
  parser.add_argument('-c', '--compressed', action='store_true',
                      help='do not decompress subarchives')
  parser.add_argument('-x', '--extract', dest='extract_dir', metavar='DIR',
                      help='directly extract unencrypted contents into a directory')
  parser.add_argument('-D', '--delete', action='store_true',
                      help='remove the input archive after writing the output')
  parser.add_argument('-R', '--replace', action='store_true',
                      help='replace the input archive with the output in the end')

  args = parser.parse_args()
  assert args.output or args.replace or args.extract_dir, 'Output (-o), replace mode (-R), or extract (-x) must be specified.'
  assert not (args.delete and args.replace), 'Delete (-D) and replace (-R) are exclusive.'
  same = args.output and os.path.samefile(args.input.name, args.output.name)
  assert not same, 'Input (-i) and output (-o) cannot be the same, use replacement (-R) instead.'

  if args.password is None:
    args.password = input('Encryption key: ').strip()
  else:
    args.password = args.password.strip()

  if not args.output and not args.extract_dir:
    dirname, basename = os.path.split(args.input.name)
    args.output = tempfile.NamedTemporaryFile(prefix=basename + '.tmp', dir=dirname, delete=False)
  return args


def convert_backup(args):
  input_name = args.input.name
  args.input.close()

  if args.extract_dir:
    os.makedirs(args.extract_dir, exist_ok=True)

  output_file = args.output
  
  with SecureTarArchive(name=input_name, mode='r', password=args.password) as archive:
    members = archive.tar.getmembers()

    # Pre-validate key on encrypted inner archives
    for member in members:
      if member.name.endswith(('.tar.gz', '.tar')):
        try:
          if not archive.validate_password(member):
            raise InvalidPasswordError("Invalid password or corrupt member")
        except (InvalidPasswordError, SecureTarError) as err:
          raise RuntimeError(f"Encryption key validation failed for '{member.name}': {err}") from err

    # Direct extraction mode
    if args.extract_dir:
      for member in members:
        norm_name = os.path.normpath(member.name).replace('\\', '/').lstrip('./')
        if norm_name.endswith('backup.json'):
          f = archive.tar.extractfile(member)
          if f:
            manifest = json.load(f)
            manifest['protected'] = False
            manifest.pop('crypto', None)
            dest = os.path.join(args.extract_dir, 'backup.json')
            with open(dest, 'w', encoding='utf-8') as out_f:
              json.dump(manifest, out_f, indent=2)
            if args.list:
              print(f"Extracted {member.name} -> {dest}")
        elif member.name.endswith(('.tar.gz', '.tar')):
          subfolder = os.path.splitext(os.path.splitext(norm_name)[0])[0]
          target_subfolder = os.path.join(args.extract_dir, subfolder)
          os.makedirs(target_subfolder, exist_ok=True)
          with archive.extract_tar(member) as stream:
            gz_stream = gzip.GzipFile(fileobj=stream) if member.name.endswith('.gz') else stream
            with tarfile.open(mode='r|*', fileobj=gz_stream) as inner_tar:
              for inner_member in inner_tar:
                inner_tar.extract(inner_member, path=target_subfolder)
          if args.list:
            print(f"Extracted {member.name} -> {target_subfolder}")
        else:
          archive.tar.extract(member, path=args.extract_dir)
          if args.list:
            print(f"Extracted {member.name}")

    # Output archive creation mode
    if output_file:
      with tarfile.open(fileobj=output_file, mode='w', format=archive.tar.format,
                        encoding=archive.tar.encoding,
                        pax_headers=archive.tar.pax_headers) as output_tar:
        for member in members:
          if args.list:
            print(member.name)

          norm_name = os.path.normpath(member.name).replace('\\', '/').lstrip('./')

          if norm_name.endswith('backup.json'):
            f = archive.tar.extractfile(member)
            manifest = json.load(f)
            manifest['protected'] = False
            manifest.pop('crypto', None)
            if not args.compressed:
              manifest['compressed'] = False
            manifest_bytes = json.dumps(manifest, indent=2).encode('utf-8')
            info = tarfile.TarInfo(name=member.name)
            info.size = len(manifest_bytes)
            info.mtime = member.mtime
            info.mode = member.mode
            output_tar.addfile(info, io.BytesIO(manifest_bytes))

          elif member.name.endswith(('.tar.gz', '.tar')):
            with archive.extract_tar(member) as stream:
              if not args.compressed and member.name.endswith('.gz'):
                # Decompress inner tar for backup deduplication
                out_name = os.path.splitext(member.name)[0]
                info = tarfile.TarInfo(name=out_name)
                info.mtime = member.mtime
                info.mode = member.mode

                # Write placeholder header and record offset
                header_pos = output_file.tell()
                info.size = 0
                buf = info.tobuf(output_tar.format, output_tar.encoding, output_tar.errors)
                output_file.write(buf)
                output_tar.offset += len(buf)

                # Stream decompressed content and track total bytes
                gz_stream = gzip.GzipFile(fileobj=stream)
                bytes_written = 0
                while True:
                  chunk = gz_stream.read(1024 * 1024)
                  if not chunk:
                    break
                  output_file.write(chunk)
                  bytes_written += len(chunk)

                # Pad to tar 512-byte block
                rem = bytes_written % tarfile.BLOCKSIZE
                pad_size = (tarfile.BLOCKSIZE - rem) if rem > 0 else 0
                if pad_size > 0:
                  output_file.write(tarfile.NUL * pad_size)
                end_pos = output_file.tell()

                # Seek back and rewrite header with actual size
                info.size = bytes_written
                output_file.seek(header_pos)
                output_file.write(info.tobuf(output_tar.format, output_tar.encoding, output_tar.errors))
                output_file.seek(end_pos)
                output_tar.offset += bytes_written + pad_size
                output_tar.members.append(info)

              else:
                # Keep subarchive compressed
                info = tarfile.TarInfo(name=member.name)
                info.size = stream.plaintext_size
                info.mtime = member.mtime
                info.mode = member.mode
                reader = ProgressReader(stream, total_size=stream.plaintext_size, name=member.name)
                output_tar.addfile(info, reader)
                if sys.stdout.isatty():
                  sys.stdout.write("\n")
                  sys.stdout.flush()

          else:
            f = archive.tar.extractfile(member)
            if f:
              output_tar.addfile(member, f)


def main(args):
  input_filename = args.input.name
  output_filename = args.output.name if args.output else None

  try:
    convert_backup(args)
  except Exception as error:
    if output_filename and os.path.exists(output_filename):
      try:
        args.output.close()
        os.remove(output_filename)
      except Exception:
        pass
    raise RuntimeError('Tar conversion failed, check the encryption key.') from error

  if args.delete:
    os.remove(input_filename)
  if args.replace and output_filename:
    shutil.move(output_filename, input_filename)


if __name__ == '__main__':
  main(parse_args())
