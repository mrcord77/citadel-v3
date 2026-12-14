"""Static contract checks for the bounded native import route; not live qualification."""
import copy
from pathlib import Path
import unittest
import yaml
from jsonschema import Draft202012Validator

PATH = '/api/v2/kms/tenants/{tenant}/projects/{project}/locations/{location}/key-rings/{ring}/native-import-jobs/{operation}'

class NativeImportContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec = yaml.safe_load(Path(__file__).with_name('openapi.yaml').read_text(encoding='utf8'))
        cls.schema = cls.spec['paths'][PATH]['get']['responses']['200']['content']['application/json']['schema']
        cls.validator = Draft202012Validator(cls.schema)

    def test_result_requires_completed_phase(self):
        for phase in ('reserved','prepared','staged','publishing','completed','cancelled'):
            sample = dict(job_id='12'*16,phase=phase,expired=False,cancellation_supported=phase in ('reserved','prepared','staged'),
                          descriptor=None,descriptor_sha256=None,descriptor_utf8=None,
                          result={'key_id':'34'*16,'version':1} if phase=='completed' else None)
            self.validator.validate(sample)
            changed=copy.deepcopy(sample)
            changed['result']=None if phase=='completed' else {'key_id':'34'*16,'version':1}
            self.assertFalse(self.validator.is_valid(changed))

    def test_routes_and_encrypted_packet_only(self):
        self.assertEqual(set(self.spec['paths'][PATH]),{'get','post','delete'})
        operation=self.spec['paths'][PATH+'/submit']['post']
        schema=operation['requestBody']['content']['application/json']['schema']
        validator=Draft202012Validator(schema)
        packet=dict(format='citadel-native-aes-import-fixture-v1',job_id='12'*16,descriptor_sha256='34'*32,wrapped='A'*568)
        validator.validate({'packet':packet})
        self.assertFalse(validator.is_valid({'plaintext':'secret'}))
        self.assertFalse(validator.is_valid({'packet':packet,'plaintext':'secret'}))
        self.assertFalse(validator.is_valid({'packet':{**packet,'wrapped':'A'*567}}))

if __name__ == '__main__': unittest.main()
