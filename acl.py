# acl.py
# Access Control List - Programmatic enforcement

def check_permission(role, action, resource):
    """
    role: 'Student', 'Security', 'Warden'
    action: 'create', 'view', 'approve', 'verify'
    resource: 'request', 'approval', 'verification'
    Returns True if allowed, False otherwise
    """

    # Access Control Matrix (as per your specification)
    permissions = {
        'Student': {
            'request': ['create', 'view'],
            'approval': ['view'],
            'verification': []
        },
        'Security': {
            'request': ['view'],
            'approval': ['create'],
            'verification': []
        },
        'Warden': {
            'request': ['view'],
            'approval': ['view'],
            'verification': ['verify']
        }
    }

    allowed_actions = permissions.get(role, {}).get(resource, [])
    return action in allowed_actions