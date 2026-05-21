from __future__ import annotations

import inspect
import sys
from typing import ForwardRef

_PATCHED = False


def patch_forward_ref() -> None:
    global _PATCHED
    if _PATCHED:
        return
    if sys.version_info < (3, 13):
        return

    eval_func = getattr(ForwardRef, "_evaluate", None)
    if not callable(eval_func):
        return

    sig = inspect.signature(eval_func)
    parameters = sig.parameters
    if "recursive_guard" not in parameters:
        return

    default_type_params = parameters["type_params"].default if "type_params" in parameters else None

    def _compat_evaluate(self, globalns, localns, *args, **kwargs):  # noqa: ANN001
        type_params = kwargs.pop("type_params", default_type_params)
        recursive_guard = kwargs.pop("recursive_guard", None)

        if len(args) == 1:
            if recursive_guard is None:
                # assume legacy call passing recursive_guard positionally
                recursive_guard = args[0]
            else:
                type_params = args[0]
        elif len(args) >= 2:
            type_params = args[0]
            recursive_guard = args[1]

        return eval_func(self, globalns, localns, type_params, recursive_guard=recursive_guard)

    ForwardRef._evaluate = _compat_evaluate  # type: ignore[assignment]
    _PATCHED = True


patch_forward_ref()
