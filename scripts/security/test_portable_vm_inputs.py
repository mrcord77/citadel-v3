"""Fast module-planning and public-artifact controls; no emulator or privileged operations."""
import hashlib,json,tempfile,unittest
from pathlib import Path,PurePosixPath
from unittest.mock import patch
import build_ubuntu_vm_inputs as builder
import portable_vm_public as public

class PortableInputsTests(unittest.TestCase):
    def test_modules_keep_dependency_order_and_deduplicate(self):
        outputs={'virtio_pci':'builtin virtio\ninsmod /lib/modules/6.8-test/kernel/virtio_ring.ko.zst\ninsmod /lib/modules/6.8-test/kernel/virtio_pci.ko.zst',
                 'virtio_blk':'insmod /lib/modules/6.8-test/kernel/virtio_ring.ko.zst\ninsmod /lib/modules/6.8-test/kernel/virtio_blk.ko.zst'}
        with patch.object(builder,'Path',PurePosixPath),patch.object(builder,'run',side_effect=lambda *args:outputs[args[-1]]):
            actual=builder.module_plan('6.8-test',['virtio_pci','virtio_blk'])
        self.assertEqual([p.name for p in actual],['virtio_ring.ko.zst','virtio_pci.ko.zst','virtio_blk.ko.zst'])

    def test_modules_reject_outside_tree_and_unexpected_commands(self):
        for line in ('insmod /home/private/module.ko','install /bin/true','insmod /lib/modules/6.8-test/a.ko injected=1'):
            with self.subTest(line=line),patch.object(builder,'Path',PurePosixPath),patch.object(builder,'run',return_value=line):
                with self.assertRaises(ValueError):builder.module_plan('6.8-test',['virtio_blk'])

    def test_public_artifact_allowlist_and_missing_control(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);manifest=root/'manifest.json'
            manifest.write_text(json.dumps(dict(source='Ubuntu',kernel_release='6.8-test',python='3.12',module_load_order=[],package_versions=[],private='DO_NOT_UPLOAD')))
            (root/'environment.txt').write_text('accel=tcg\nPRIVATE=DO_NOT_UPLOAD\n'+'ab'*32+'  /private/citadel-api\n'+'cd'*32+'  /private/citadel\n')
            for phase,boot in [('prepare','00000000-0000-0000-0000-000000000001'),('restore','00000000-0000-0000-0000-000000000002')]:
                (root/(phase+'.serial.log')).write_text('SECRET=DO_NOT_UPLOAD\nGUEST_BOOT='+boot+'\nCLEAN_RESTORE_GUEST_EXIT=0\n')
            (root/'location-checkpoint.json').write_text(json.dumps(dict(result='PASS',http=[],denials=[],startup_controls=[],credentials='DO_NOT_UPLOAD')))
            (root/'location-checkpoint-restore.json').write_text(json.dumps(dict(result='PASS',source_disk_absent=True,distinct_boots=True,exact_original_message=True,revoked_credential_denied=True,http=[],credentials='DO_NOT_UPLOAD')))
            receipt=public.collect(root,manifest)
            self.assertEqual(receipt['result'],'PASS');self.assertNotIn('DO_NOT_UPLOAD',json.dumps(receipt))
            self.assertEqual(receipt['phases']['prepare']['serial_sha256'],hashlib.sha256((root/'prepare.serial.log').read_bytes()).hexdigest())
            (root/'restore.serial.log').unlink()
            self.assertEqual(public.collect(root,manifest)['result'],'FAILED')

    def test_matching_boots_are_a_failed_control(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            for phase in ('prepare','restore'):(root/(phase+'.serial.log')).write_text('GUEST_BOOT=00000000-0000-0000-0000-000000000001\nCLEAN_RESTORE_GUEST_EXIT=0\n')
            value=public.collect(root,root/'missing-manifest')
            self.assertFalse(value['distinct_guest_boots']);self.assertEqual(value['result'],'FAILED')

    def test_eight_profile_receipt_cannot_qualify_the_ninth(self):
        from signing_provisioning import PROFILES
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            profiles=[profile[0] for profile in PROFILES]
            prepared=dict(result='PASS',profiles=profiles,completed=8,
                          material_committed_reserved=8,real_post_material_process_cuts=8,
                          private_fixture='DO_NOT_UPLOAD')
            restored=dict(result='PASS',profiles=profiles,http=[],source_disk_absent=True,
                          native_archive_restored=True,exact_material_preserved=True,no_extra_keys=True,
                          withdrawn_key_denied=True,revoked_creator_denied=True,private_fixture='DO_NOT_UPLOAD')
            (root/'signing-create.json').write_text(json.dumps(prepared))
            (root/'signing-create-restored.json').write_text(json.dumps(restored))
            self.assertEqual(public.collect_signing(root)['profiles'],8)
            self.assertNotIn('DO_NOT_UPLOAD',json.dumps(public.collect_signing(root)))
            with self.assertRaises(ValueError):public.collect_signing(root,include_slh=True)

    def test_ninth_profile_requires_every_completed_pending_restart_control(self):
        from signing_provisioning import PROFILES, SLH
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            profiles=[profile[0] for profile in PROFILES+(SLH,)]
            prepared=dict(result='PASS',profiles=profiles,completed=9,
                          material_committed_reserved=9,real_post_material_process_cuts=9)
            restored=dict(result='PASS',profiles=profiles,http=[],checks=[],source_disk_absent=True,
                          native_archive_restored=True,exact_material_preserved=True,no_extra_keys=True,
                          withdrawn_key_denied=True,revoked_creator_denied=True,
                          unauthorized_signer_denials=36,withdrawn_signing_denials=2)
            (root/'signing-create.json').write_text(json.dumps(prepared))
            (root/'signing-create-restored.json').write_text(json.dumps(restored))
            with self.assertRaises(ValueError):public.collect_signing(root,include_slh=True)

if __name__=='__main__':unittest.main()
