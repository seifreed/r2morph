import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from examples import validation_example
from r2morph import EngineRunOptions


class ValidationExampleTests(unittest.TestCase):
    def test_runtime_example_executes_engine_with_configured_validator(self) -> None:
        engine = Mock()
        engine.__enter__ = Mock(return_value=engine)
        engine.__exit__ = Mock(return_value=None)
        engine.load_binary.return_value = engine
        engine.analyze.return_value = engine
        engine.run.return_value = {
            "validation": {
                "runtime": {"status": "passed", "checks_performed": 3, "errors": []},
            }
        }
        validator = Mock()
        with (
            patch.object(validation_example, "MorphEngine", return_value=engine),
            patch.object(validation_example, "BinaryValidator", return_value=validator),
        ):
            validation_example.demo_runtime_validation(Path("input.bin"), None)

        options = engine.run.call_args.args[0]
        self.assertIsInstance(options, EngineRunOptions)
        self.assertEqual(options.validation_mode, "runtime")
        self.assertIs(options.runtime_validator, validator)
        engine.add_mutation.assert_called_once_with("nop")
