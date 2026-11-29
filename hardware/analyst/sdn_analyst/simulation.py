"""In-memory action simulator; intentionally has no device/network implementation."""
from .actions import validate_bundle


def simulate(bundle):
    validate_bundle(bundle)
    return {'simulation':True,'device_action_executed':False,'candidate_id':bundle['candidate_id'],
        'action_type':bundle['action_type'],'target':bundle['target'],'parameters':bundle['parameters'],
        'result':'Recorded simulated action; no device function was invoked.'}
