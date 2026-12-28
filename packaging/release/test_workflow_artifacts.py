#!/usr/bin/env python3
"""Keep prepared OS media out of the artifacts used for public release."""
from pathlib import Path
import re
import unittest

import support

WORKFLOWS = Path(__file__).resolve().parents[2]/'.github/workflows'


def artifact_steps(text, action):
    steps = re.split(r'^      - |^  (?=[a-z])', text, flags=re.M)
    return [step for step in steps
            if re.search(rf'^(?:        )?uses: actions/{action}-artifact@', step, re.M)]


class WorkflowArtifactContracts(unittest.TestCase):
    def test_native_and_oci_builders_install_the_package_toolchain(self):
        workflow = (WORKFLOWS/'installer-release.yml').read_text()
        container = (Path(__file__).parents[1]/'oci/Containerfile').read_text()
        # The official Bookworm image can lag behind the Rust release.
        # Both builders pin the same bootstrap image and explicitly install
        # and select the compiler checked by both packaging scripts.
        image = r'rust:\d+\.\d+\.\d+-bookworm@sha256:[0-9a-f]{64}'
        images = re.findall(r'^\s+(' + image + r')\s+\\$', workflow, re.M)
        self.assertEqual(len(images), 1)
        self.assertEqual(re.findall(r'^FROM (' + image + r') AS build$', container, re.M), images)
        package_builder = (Path(__file__).parent/'build.sh').read_text()
        payload_builder = (Path(__file__).parent/'build-musl.sh').read_text()
        payload_version = re.search(r'^export RUSTUP_TOOLCHAIN=(\d+\.\d+\.\d+)$',
                                    payload_builder, re.M)
        package_version = re.search(r'^\[ .*rustc --version.* = (\d+\.\d+\.\d+) \]',
                                    package_builder, re.M)
        self.assertIsNotNone(payload_version)
        self.assertIsNotNone(package_version)
        self.assertEqual(package_version[1], payload_version[1])
        install = 'rustup toolchain install "$RUSTUP_TOOLCHAIN" --profile minimal --no-self-update'
        for text, build in [(workflow, 'bash packaging/release/build.sh'),
                            (container, 'cargo build --locked --release -p httpjet')]:
            self.assertEqual(re.findall(r'\bRUSTUP_TOOLCHAIN=(\S+)', text), [payload_version[1]])
            self.assertLess(text.index(images[0]), text.index('RUSTUP_TOOLCHAIN='))
            self.assertLess(text.index('RUSTUP_TOOLCHAIN='), text.index(install))
            self.assertLess(text.index(install), text.index(build))

    def test_prepared_media_are_separate_from_the_signed_candidate(self):
        text = (WORKFLOWS/'installer-release.yml').read_text()
        uploads = artifact_steps(text, 'upload')
        prepared = {row['id'] for row in support.rows()
                    if row['source'].get('recipe') in ('devuan-sysv', 'slackware-sysv')}
        self.assertEqual(prepared, {'devuan-stable-amd64', 'slackware-15.0-amd64'})
        for row in prepared:
            name = 'qualification-rootfs-' + row
            steps = [step for step in uploads if 'name: ' + name + '\n' in step]
            self.assertEqual(len(steps), 1)
            self.assertIn(f'path: image-inputs/{name}.tar.gz', steps[0])
        image_steps = [step for step in uploads if 'name: qualification-images\n' in step]
        self.assertEqual(len(image_steps), 1)
        self.assertIn('path: image-inputs/qualification-images.json', image_steps[0])
        candidate = [step for step in uploads if 'name: signed-candidate\n' in step]
        self.assertEqual(len(candidate), 1)
        self.assertIn('            candidate/\n            !candidate/qualification-rootfs-*.tar.gz\n',
                      candidate[0])

    def test_build_only_publisher_downloads_only_the_named_signed_candidate(self):
        text = (WORKFLOWS/'installer-publish-now.yml').read_text()
        steps = artifact_steps(text, 'download')
        self.assertEqual(len(steps), 1)
        self.assertIn('name: signed-candidate\n', steps[0])
        self.assertIn('path: candidate-input\n', steps[0])
        self.assertIn('run-id: ${{ inputs.candidate_run_id || github.event.workflow_run.id }}', steps[0])
        self.assertNotRegex(steps[0], r'\bpattern:')


if __name__ == '__main__':
    unittest.main()
