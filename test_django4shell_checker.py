import tempfile
import unittest
from pathlib import Path

import django4shell_checker as d

MODELS = """
from django.contrib.gis.db import models
class Elevation(models.Model):
    name = models.CharField(max_length=50)
    rast = models.RasterField()
class Shop(models.Model):
    point = models.PointField()
"""
FORMS = """
class ElevationForm(forms.ModelForm):
    class Meta:
        model = Elevation
        fields = "__all__"
class ShopForm(forms.ModelForm):
    class Meta:
        model = Shop
        fields = "__all__"
admin.site.register(Elevation)
"""


class Tests(unittest.TestCase):
    def project(self, requirements, **files):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        Path(t.name, "requirements.txt").write_text(requirements)
        for name, text in files.items():
            Path(t.name, name + ".py").write_text(text)
        root = Path(t.name)
        return d.verdict(d.find_versions(root), *d.scan_code(root)), d.scan_code(root)

    def test_versions(self):
        for version, expected in [("6.1.3", "vulnerable"), ("6.1.4", "fixed"), ("5.2.19", "vulnerable"), ("6.0", "vulnerable"),
                                  ("5.2.20", "fixed"), ("4.2.10", "potentially vulnerable"), ("6.2.0", "unknown")]:
            self.assertEqual(d.check_version(version), expected, version)

    def test_exposed(self):
        verdict, (models, writers) = self.project("Django==6.1.3\n", models=MODELS, forms=FORMS)
        self.assertTrue(verdict.startswith("EXPOSED"))
        self.assertEqual(list(models), ["Elevation"])
        self.assertEqual(len(writers), 2)

    def test_not_exposed(self):
        self.assertIn("is fixed", self.project("django==6.1.4\n", models=MODELS, forms=FORMS)[0])
        self.assertTrue(self.project("django==6.1.3\n", models=MODELS)[0].startswith("REVIEW"))
        self.assertTrue(self.project("django==6.1.3\n", forms=FORMS)[0].startswith("No RasterField"))

    def test_startup_files(self):
        with tempfile.TemporaryDirectory() as t:
            Path(t, "sitecustomize.py").write_text("")
            Path(t, "normal.py").write_text("")
            self.assertEqual(len(d.startup_files(t)), 1)


if __name__ == "__main__":
    unittest.main()
