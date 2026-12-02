"""Public ICU startup data must not expand the private filesystem boundary."""
from pathlib import Path
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from piengine import sandbox


class IcuTimezoneTests(unittest.TestCase):
    directory = Path("/private/var/db/timezone/tz/test-version/icutz")

    @staticmethod
    def info(mode, uid=0):
        return SimpleNamespace(st_mode=mode, st_uid=uid)

    def test_only_regular_root_owned_nonwritable_files_are_granted(self):
        files = [self.directory / name for name in (
            "icutz-good.dat", "icutz-link.dat", "icutz-user.dat", "icutz-writable.dat")]
        metadata = {
            files[0]: self.info(stat.S_IFREG | 0o644),
            files[1]: self.info(stat.S_IFLNK | 0o777),
            files[2]: self.info(stat.S_IFREG | 0o644, uid=501),
            files[3]: self.info(stat.S_IFREG | 0o664),
        }
        def inspect(path):
            return metadata.get(path, self.info(stat.S_IFDIR | 0o755))
        with patch.object(Path, "resolve", return_value=self.directory), \
             patch.object(Path, "glob", return_value=files), \
             patch.object(Path, "lstat", autospec=True, side_effect=inspect):
            self.assertEqual(sandbox._icu_timezone_files(), [str(files[0])])

    def test_resolved_directory_cannot_escape_timezone_tree(self):
        for directory in (Path("/Users/example/private"), Path("/private/var/db"),
                          Path("/private/var/db/timezone")):
            with self.subTest(directory=directory), \
                 patch.object(Path, "resolve", return_value=directory), \
                 patch.object(Path, "lstat") as inspect:
                self.assertEqual(sandbox._icu_timezone_files(), [])
                inspect.assert_not_called()

    def test_untrusted_or_writable_ancestor_prevents_grant(self):
        for info in (self.info(stat.S_IFDIR | 0o775),
                     self.info(stat.S_IFDIR | 0o755, uid=501),
                     self.info(stat.S_IFLNK | 0o755)):
            def inspect(path):
                return info if path == self.directory.parent else self.info(stat.S_IFDIR | 0o755)
            with self.subTest(info=info), \
                 patch.object(Path, "resolve", return_value=self.directory), \
                 patch.object(Path, "lstat", autospec=True, side_effect=inspect), \
                 patch.object(Path, "glob") as listing:
                self.assertEqual(sandbox._icu_timezone_files(), [])
                listing.assert_not_called()

    def test_missing_data_or_symlink_loop_fail_closed(self):
        for error in (FileNotFoundError(), PermissionError(), RuntimeError("symlink loop")):
            with self.subTest(error=error), patch.object(Path, "resolve", side_effect=error):
                self.assertEqual(sandbox._icu_timezone_files(), [])

    def test_incomplete_file_inspection_discards_grants(self):
        with patch.object(Path, "resolve", return_value=self.directory), \
             patch.object(Path, "lstat", return_value=self.info(stat.S_IFDIR | 0o755)), \
             patch.object(Path, "glob", side_effect=PermissionError()):
            self.assertEqual(sandbox._icu_timezone_files(), [])

    def test_profile_adds_literals_without_parent_or_other_permissions(self):
        data = str(self.directory / "icutz44l.dat")
        with patch.object(sandbox, "_icu_timezone_files", return_value=[data]):
            profile = sandbox.seatbelt_profile("/private/tmp/pi-test", "/usr/bin/python3")
        self.assertIn(f'(literal "{data}")', profile)
        self.assertNotIn('(subpath "/private/var/db', profile)
        self.assertNotIn("allow network", profile)
        self.assertNotIn("allow mach-lookup", profile)


if __name__ == "__main__":
    unittest.main()
