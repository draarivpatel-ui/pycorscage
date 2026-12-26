"""Shared helpers for generated unittest matrices."""

from __future__ import annotations

from pycorscage import create_cors_policy


def add_matrix_tests(cls, prefix, cases, body):
    """Attach one independently counted unittest method per matrix case."""

    for index, case in enumerate(cases):
        name = "test_" + prefix + "_" + format(index + 1, "03d")

        def test(self, case=case, body=body):
            body(self, case)

        test.__name__ = name
        test.__doc__ = prefix + " " + repr(case)
        setattr(cls, name, test)
    return cls


def make_policy(**overrides):
    config = {
        "allowed_origins": ["https://app.example.com"],
        "allowed_methods": ["GET", "POST"],
        "allowed_headers": ["content-type"],
        "expose_headers": ["x-request-id"],
        "max_age": 30,
    }
    config.update(overrides)
    return create_cors_policy(**config)
