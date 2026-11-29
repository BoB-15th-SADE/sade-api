"""What a failed mapping job records: the mapper's own input errors by name, anything else as "mapping failed"."""
from sade_analysis_worker.mapping.model import MappingRetryableError
from sade_analysis_worker.mapping.worker import failure_text


def test_keeps_the_mappers_own_input_errors():
    assert failure_text(ValueError("Ambiguous service ownership: tax")) == "ValueError: Ambiguous service ownership: tax"
    assert failure_text(ValueError("Ambiguous scan request order")) == "ValueError: Ambiguous scan request order"


def test_hides_every_other_error_text():
    # Other messages can carry input values (a path, a log field), so they stay out of the job record.
    assert failure_text(ValueError("bad value /api/users/kim@example.com")) == "ValueError: mapping failed"
    assert failure_text(KeyError("Ambiguous service ownership: tax")) == "KeyError: mapping failed"
    assert failure_text(MappingRetryableError("Main inputs changed during mapping")) == "MappingRetryableError: mapping failed"


def test_hides_an_overlong_known_message():
    assert failure_text(ValueError("Ambiguous service ownership: " + "x" * 400)) == "ValueError: mapping failed"
