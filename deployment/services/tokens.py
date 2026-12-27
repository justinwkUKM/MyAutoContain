"""One JWT profile for the workload issuer and gateway."""

import jwt
from policy import AUDIENCE, ISSUER, workload_token_candidate


def verify(token, public_key):
    if not workload_token_candidate(token):
        raise ValueError("invalid_workload_token")
    try:
        claims = jwt.decode(
            token,
            public_key,
            algorithms=["ES256"],
            issuer=ISSUER,
            audience=AUDIENCE,
            options={
                "require": ["sub", "exp", "iat", "jti", "root_jti", "depth", "scopes"],
                "strict_aud": True,
            },
        )
    except (jwt.PyJWTError, TypeError, ValueError) as exc:
        raise ValueError("invalid_workload_token") from exc
    if not (
        isinstance(claims["scopes"], list)
        and all(isinstance(s, str) for s in claims["scopes"])
        and isinstance(claims["root_jti"], str)
        and type(claims["depth"]) is int
    ):
        raise ValueError("invalid_workload_claims")
    return claims
