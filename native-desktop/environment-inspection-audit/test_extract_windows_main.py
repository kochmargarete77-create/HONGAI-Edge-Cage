import io
import unittest
from zipfile import ZipFile
from extract_windows_main import main_entry, entry_index, NS

def manifest(executable='app/Claude.exe', extra=''):
    return ('<Package xmlns="'+NS[1:-1]+'"><Identity Name="Claude"/><Applications><Application Id="Claude" Executable="'+executable+'"/>'+extra+'</Applications></Package>').encode()

class MainImageSelectionTests(unittest.TestCase):
    def test_selects_only_the_declared_original_main(self):
        self.assertEqual(main_entry(manifest('app\\Claude.exe')), 'app/Claude.exe')

    def test_rejects_escape_ambiguous_or_foreign_main(self):
        for value in ('../Claude.exe','/Claude.exe','C:\\Claude.exe','app//Claude.exe','app/./Claude.exe','app/other.exe'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                main_entry(manifest(value))
        with self.assertRaises(ValueError):
            main_entry(manifest(extra='<Application Id="Claude" Executable="Claude.exe"/>'))
        with self.assertRaises(ValueError):
            main_entry(b'<!DOCTYPE Package>'+manifest())
        with self.assertRaises(ValueError):
            main_entry(('<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE Package><Package/>').encode('utf-16'))

    def test_duplicate_and_traversing_archive_entries_are_rejected(self):
        for names in (('Claude.exe','CLAUDE.EXE'), ('../Claude.exe',), ('/Claude.exe',)):
            stream = io.BytesIO()
            with ZipFile(stream, 'w') as archive:
                for name in names:
                    archive.writestr(name, b'fixture')
            stream.seek(0)
            with ZipFile(stream) as archive, self.assertRaises(ValueError):
                entry_index(archive)

if __name__ == '__main__':
    unittest.main()
