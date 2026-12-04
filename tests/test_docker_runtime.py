"""1.93.0: DockerRuntime, the docker command's mapping of the service interface, on a FakeDocker alone."""
from __future__ import annotations

import io
import json
import tarfile
from pathlib import Path

import pytest

from liminal_libs.instances import Refusal
from liminal_libs.machines import containers as C
from liminal_libs.machines.containerhost import Create
from liminal_libs.machines.dockerruntime import DockerFailed, DockerRuntime, bridge_name
from liminal_libs.machines.plans import Cancelled
from liminal_libs.machines.standins import FakeDocker

import svcworld as W

pytestmark = pytest.mark.usefixtures("no_outside")


def _rt(fake=None, **kw):
    fake = fake or FakeDocker()
    return DockerRuntime(["wsl", "-d", "Liminal-Ubuntu", "--exec", "docker"], fake, fake.stream,
                         version=fake.version, wsl=True, **kw), fake


def _create(rt, spec=None, **kw):
    s = C.ServiceSpec.of(spec or W.spec(seeds=[{"volume": "home", "path": "a.cfg", "text": "x" * 100}]))
    part = s.parts[0]
    c = Create(C.container_name(s.sid, part.name), part, C.labels(s, part.name, "current", "windows::T", "now"),
               ((C.volume_name(s.sid, "home"), "/var/jenkins_home"),), part.ports, dict(part.env), kw.get("secrets", {}))
    rt.create(c)
    return s


def test_every_command_goes_through_the_engines_prefix():
    rt, fake = _rt()
    _create(rt)
    assert all(c["argv"][:5] == ["wsl", "-d", "Liminal-Ubuntu", "--exec", "docker"] for c in fake.calls)


def test_the_label_holds_the_spec_without_its_seeds_texts():
    rt, fake = _rt()
    s = _create(rt)
    labels = fake.containers["liminal-jenkins-ci-controller"]["labels"]
    held = json.loads(labels["liminal.spec"])
    assert held["parts"][0]["seeds"][0]["text"] == "" and labels["liminal.spec-sha"] == s.sha()
    rows = rt.hosted()
    assert rows[0]["sid"] == "jenkins/ci" and rows[0]["parts"][0]["role"] == "current"


def test_the_one_before_an_unproven_update_is_read_back_as_a_previous_container_and_the_engine_keeps_its_name():
    """1.111.0: …-before, the name a container is kept under until the update that replaced it has answered. Docker
    keeps it (a name is the one thing of a container that can be changed); the base's Runtime keeps none."""
    from liminal_libs.machines.containerhost import Runtime

    rt, fake = _rt()
    _create(rt)
    name = "liminal-jenkins-ci-controller"
    assert rt.keeps_before() is True and Runtime().keeps_before() is False
    rt.rename(name, C.before_name("jenkins/ci", "controller"))
    assert sorted(fake.containers) == [name + "-before"]
    assert rt.hosted()[0]["parts"][0]["role"] == "previous" and rt.state(name + "-before")["role"] == "previous"
    assert rt.facts(None, "jenkins/ci")["containers"][name + "-before"]["role"] == "previous"
    rt.rename(name + "-before", name + "-previous")
    assert rt.state(name + "-previous")["role"] == "previous" and rt.state(name + "-before") is None


def test_a_renamed_container_is_read_back_as_the_previous():
    rt, fake = _rt()
    _create(rt)
    rt.rename("liminal-jenkins-ci-controller", "liminal-jenkins-ci-controller-previous")
    assert rt.hosted()[0]["parts"][0]["role"] == "previous"


def test_a_command_line_too_long_is_refused_in_words():
    rt, fake = _rt()
    with pytest.raises(Refusal, match="longer than"):
        _create(rt, W.spec(env={f"K{i}": "v" * 4000 for i in range(9)}))
    assert fake.calls == []


def test_logs_are_merged_in_the_order_written():
    rt, fake = _rt()
    _create(rt)
    fake.logs["liminal-jenkins-ci-controller"] = ["2026-11-25T10:00:02Z second", "2026-11-25T10:00:01Z first"]
    from liminal_libs import logs

    # shown in the logs' form: local time, microseconds, its offset (libs 1.115.0)
    assert rt.logs("liminal-jenkins-ci-controller", 10) == [f"{logs.shown('2026-11-25T10:00:01Z')} first",
                                                            f"{logs.shown('2026-11-25T10:00:02Z')} second"]
    assert logs.when(rt.logs("liminal-jenkins-ci-controller", 10)[0].split()[0]) == logs.when("2026-11-25T10:00:01Z")


def test_a_stopped_containers_file_is_read_through_cp():
    rt, fake = _rt()
    _create(rt)
    fake.volumes["liminal-jenkins-ci-home"]["files"]["secrets/p"] = b"pw"
    assert rt.read("liminal-jenkins-ci-controller", "/var/jenkins_home/secrets/p", 100) == b"pw"
    assert fake.argv_of("cp")[-1][-2:] == ["liminal-jenkins-ci-controller:/var/jenkins_home/secrets/p", "-"]


def test_the_bridge_name_fits_linux():
    assert len(bridge_name("liminal-" + "x" * 60)) == 15


def test_a_volume_of_another_service_is_never_made_over():
    rt, fake = _rt()
    fake.volumes["liminal-jenkins-ci-home"] = {"labels": {"liminal.service": "gocd/ci"}, "files": {}}
    with pytest.raises(Refusal, match="is not jenkins/ci's"):
        rt.make_volume("liminal-jenkins-ci-home", C.volume_labels("jenkins/ci", "home", "p", "now"))


def test_remove_never_takes_the_volumes():
    rt, fake = _rt()
    _create(rt)
    rt.remove("liminal-jenkins-ci-controller")
    assert fake.argv_of("rm")[-1][-2:] == ["rm", "liminal-jenkins-ci-controller"]
    assert "liminal-jenkins-ci-home" in fake.volumes


def test_the_stand_in_refuses_what_docker_refuses():
    """1.111.0: where an undo's order shows, the stand-in answers as Docker does. 1.93.0's wrote over the container
    that held a name at a rename and removed a network under a running container, so a wrong undo passed its tests."""
    rt, fake = _rt()
    _create(rt)
    name = "liminal-jenkins-ci-controller"
    fake.containers[name + "-previous"] = dict(fake.containers[name], name=name + "-previous", id="b" * 64)
    with pytest.raises(DockerFailed, match="is already in use"):
        rt.rename(name + "-previous", name)
    assert fake.containers[name]["id"] != "b" * 64 and name + "-previous" in fake.containers  # nothing written over
    fake.networks["liminal-jenkins-ci"] = {"id": "c" * 64, "labels": {}, "options": {}, "subnet": "", "gateway": ""}
    fake.containers[name]["network"] = "liminal-jenkins-ci"
    rt.start(name)
    with pytest.raises(DockerFailed, match="active endpoints"):
        rt.drop_network("liminal-jenkins-ci")
    with pytest.raises(DockerFailed, match="cannot remove a running container"):
        rt.remove(name)
    rt.stop(name, 1)
    rt.remove(name)
    rt.drop_network("liminal-jenkins-ci")
    assert name not in fake.containers and "liminal-jenkins-ci" not in fake.networks


# -- 1.111.0: a restore never empties a volume before its backup is read back, and never loads a backup whole ---------------
HOME = "liminal-jenkins-ci-home"
PIN = "docker.io/jenkins/jenkins:2.528.2-lts-jdk21@" + W.DIG


def _backup(tmp_path, files, top=None):
    """A backup as an image's tar writes it: the volume's top folder first ("./", its mode, uid and gid), then its
    files."""
    path = tmp_path / "home.tar"
    with tarfile.open(path, "w", format=tarfile.GNU_FORMAT) as tar:
        if top is not None:
            info = tarfile.TarInfo("./")
            info.type, (info.mode, info.uid, info.gid) = tarfile.DIRTYPE, top
            tar.addfile(info)
        for name, data in files.items():
            info = tarfile.TarInfo("./" + name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return path


def _volume(fake, files):
    fake.volumes[HOME] = {"labels": {}, "files": dict(files)}
    return fake.volumes[HOME]


def _fails_at(fake, word, words):
    """One run alone fails, by its order: the one whose command holds `word`."""
    def before(args):
        if word in args:
            fake.fail["run"] = words
        else:
            fake.fail.pop("run", None)
    fake.before["run"] = before


def test_a_restore_reads_the_backup_back_beside_the_data_and_only_then_replaces_it(tmp_path):
    rt, fake = _rt()
    vol = _volume(fake, {"jobs.xml": b"newer", "plugins/new.jpi": b"n"})
    source = _backup(tmp_path, {"jobs.xml": b"<jobs/>", ".hidden/key": b"k"}, top=(0o750, 1000, 1000))
    assert rt.restore(HOME, PIN, source, lambda s: None, lambda: False) == source.stat().st_size
    assert vol["files"] == {"jobs.xml": b"<jobs/>", ".hidden/key": b"k"} and vol["folders"] == set()
    assert vol["top"] == (1000, 1000, 0o750)  # the top folder's owner and mode, from the backup's own first entry
    runs = [c for c in fake.calls if c["key"] == "run"]
    entries = [c["argv"][c["argv"].index("--entrypoint") + 1] for c in runs]
    # what a restore left before, the room read, its folder, the backup read back into it, and only then the old data
    # deleted
    assert entries == ["find", "df", "mkdir", "tar", "find", "find", "rmdir", "tar"]
    assert "!" not in runs[0]["argv"] and "!" in runs[4]["argv"] and "-exec" in runs[5]["argv"]
    assert f"{HOME}:/v:ro" in runs[1]["argv"] and runs[1]["argv"][-2:] == ["-Pk", "/v"]  # read only
    # fed from its file, mapped: never bytes read whole into this process (1.93.0's read_bytes)
    assert runs[3]["stdin"] == ("fed", "mmap", source.stat().st_size)
    assert all(c["argv"][c["argv"].index("--network") + 1] == "none" and "--rm" in c["argv"] for c in runs)


def test_a_backup_that_cannot_be_read_back_leaves_the_volume_as_it_was(tmp_path):
    rt, fake = _rt()
    held = {"jobs.xml": b"newer", "plugins/new.jpi": b"n"}
    vol = _volume(fake, held)
    source = _backup(tmp_path, {"jobs.xml": b"<jobs/>"})
    _fails_at(fake, "-xf", "tar: Unexpected EOF in archive")
    # 1.111.0: said as a restore that changed nothing (containers.Unchanged), so a Roll back… starts again what it stopped
    with pytest.raises(C.Unchanged, match=f"could not be read back into {HOME}") as e:
        rt.restore(HOME, PIN, source, lambda s: None, lambda: False)
    assert "Unexpected EOF" in str(e.value) and "the volume is as it was" in str(e.value) and str(source) in str(e.value)
    assert vol["files"] == held and vol["folders"] == set()  # nothing deleted; its folder taken away again


def test_a_backup_that_is_no_archive_is_empty_or_is_gone_changes_nothing(tmp_path):
    """1.111.0 (finding b): each is refused on this machine, its tar's headers walked, before any command: one that is
    no archive no longer reaches the engine's tar to be refused there."""
    rt, fake = _rt()
    held = {"jobs.xml": b"newer"}
    vol = _volume(fake, held)
    bad = tmp_path / "home.tar"
    bad.write_bytes(b"not an archive at all " * 100)
    with pytest.raises(C.Unchanged, match=f"is not a whole tar .*nothing of {HOME} is changed"):
        rt.restore(HOME, PIN, bad, lambda s: None, lambda: False)
    bad.write_bytes(b"x" * 2048)  # whole blocks, and no archive
    with pytest.raises(C.Unchanged, match=f"is not a whole tar .*nothing of {HOME} is changed"):
        rt.restore(HOME, PIN, bad, lambda s: None, lambda: False)
    bad.write_bytes(b"")
    with pytest.raises(C.Unchanged, match=f"is empty: nothing of {HOME} is changed"):
        rt.restore(HOME, PIN, bad, lambda s: None, lambda: False)
    with pytest.raises(C.Unchanged, match=f"cannot be read .*nothing of {HOME} is changed"):
        rt.restore(HOME, PIN, tmp_path / "none.tar", lambda s: None, lambda: False)
    assert fake.calls == [] and vol["files"] == held  # no command at all


# -- 1.111.0 (finding b): a backup is kept, and put back, only whole ---------------------------------------------------------
def _cut(path, keep):
    data = path.read_bytes()
    path.write_bytes(data[:keep])
    return path


def test_a_tar_is_whole_once_every_entry_and_the_archives_end_are_there_read_at_its_headers_alone(tmp_path):
    big = b"j" * (600 << 10)
    source = _backup(tmp_path, {"jobs.xml": b"<jobs/>", "big.bin": big}, top=(0o750, 1000, 1000))
    read = []

    class Counted(io.FileIO):
        def read(self, n=-1):
            got = super().read(n)
            read.append(len(got))
            return got

        def readinto(self, b):
            n = super().readinto(b)
            read.append(n or 0)
            return n
    seen = C.whole_tar(source, opener=lambda p, mode: Counted(str(p), "r"))
    assert seen.size == source.stat().st_size and seen.holds == len(big) + len(b"<jobs/>")
    assert sum(read) < 16 << 10  # its headers and its end alone, never the 600 KB entry
    assert C.looks_whole(source)
    with tarfile.open(source) as tar:
        jobs, last = tar.getmember("./jobs.xml"), tar.getmember("./big.bin")
    ends = last.offset_data + -(-last.size // 512) * 512  # where its entries end (the archive's end comes after)
    for keep, why in ((last.offset_data + 4096, "cut inside an entry"),
                      (jobs.offset_data + 512, "cut after an entry, before the next"),
                      (ends, "cut where its entries end, without the archive's end"),
                      (ends + 512, "cut inside the archive's end")):
        cut = tmp_path / f"cut-{keep}.tar"
        cut.write_bytes(source.read_bytes()[:keep])
        with pytest.raises(Refusal, match="is not a whole tar"):
            C.whole_tar(cut)
        assert not C.looks_whole(cut), why
    # the cheap look is fooled by an entry of zeros cut inside it: the deep look, made before anything is changed, is not
    zeros = _cut(_backup(tmp_path, {"empty.img": bytes(64 << 10)}), 512 * 2 + (32 << 10))
    assert C.looks_whole(zeros)
    with pytest.raises(Refusal, match="is not a whole tar"):
        C.whole_tar(zeros)
    # a tar whose last entry ends where the file ends, without the two empty blocks: the cheap look and the deep both
    plain = tmp_path / "plain.tar"
    with tarfile.open(plain, "w", format=tarfile.GNU_FORMAT) as tar:
        info = tarfile.TarInfo("a")
        info.size = 512
        tar.addfile(info, io.BytesIO(b"a" * 512))
    _cut(plain, 1024)  # one header and its one block: no end
    assert not C.looks_whole(plain)
    with pytest.raises(Refusal, match="without the end of an archive"):
        C.whole_tar(plain)


def test_a_backup_is_kept_only_once_it_is_whole(tmp_path):
    rt, fake = _rt()
    _volume(fake, {"jobs.xml": b"<jobs/>" * 400})
    into = tmp_path / "home.tar"
    assert rt.backup(HOME, PIN, into, lambda s: None, lambda: False) == into.stat().st_size
    assert C.whole_tar(into).holds == len(b"<jobs/>" * 400)
    real = fake._run

    def cut_short(args, stdin, out):  # the stream ends early, and docker says nothing of it
        answer = real(args, stdin, out)
        if out:
            _cut(Path(out), 1536)
        return answer
    fake._run = cut_short
    into.unlink()
    with pytest.raises(Refusal, match="is not a whole tar"):
        rt.backup(HOME, PIN, into, lambda s: None, lambda: False)
    assert not into.exists()  # never kept as a backup


def test_a_backup_cut_short_is_refused_before_any_command(tmp_path):
    rt, fake = _rt()
    held = {"jobs.xml": b"newer"}
    vol = _volume(fake, held)
    source = _cut(_backup(tmp_path, {"jobs.xml": b"<jobs/>" * 300}), 1536)
    with pytest.raises(C.Unchanged, match=f"is not a whole tar.*nothing of {HOME} is changed"):
        rt.restore(HOME, PIN, source, lambda s: None, lambda: False)
    assert fake.calls == [] and vol["files"] == held


# -- 1.111.0 (the user's answer D): a restore with no room for both copies is refused, nothing changed ------------------------
def test_a_restore_without_room_for_both_is_refused_before_anything_is_read_back(tmp_path):
    rt, fake = _rt()
    held = {"jobs.xml": b"newer"}
    vol = _volume(fake, held)
    source = _backup(tmp_path, {"jobs.xml": b"j" * 5000, "b": b"b" * 4000})
    fake.room[HOME] = 2048  # two KB free, and the backup's data needs 9,000 bytes
    with pytest.raises(C.Unchanged) as e:
        rt.restore(HOME, PIN, source, lambda s: None, lambda: False)
    words = str(e.value)
    assert "no room for" in words and "9,000 bytes" in words and "2,048 are free" in words
    assert "6,952 more are needed" in words and f"nothing of {HOME} is changed" in words
    runs = [c["argv"][c["argv"].index("--entrypoint") + 1] for c in fake.calls if c["key"] == "run"]
    assert runs == ["find", "df"]  # what an earlier restore left taken away, the room read: nothing read back
    assert vol["files"] == held and vol["folders"] == set()


def test_a_restore_whose_room_cannot_be_read_says_so_and_goes_on(tmp_path):
    rt, fake = _rt()
    vol = _volume(fake, {"jobs.xml": b"newer"})
    source = _backup(tmp_path, {"jobs.xml": b"<jobs/>"})
    fake.room[HOME] = None  # an image without df
    said = []
    rt.restore(HOME, PIN, source, said.append, lambda: False)
    assert vol["files"] == {"jobs.xml": b"<jobs/>"}
    assert any("could not be read" in s and "left as it was if there is no room" in s for s in said)


# -- 1.111.0 (the user's answer 6: "Restore first, swap after"): read back first, replaced only when asked --------------------
def test_a_staged_restore_replaces_nothing_until_asked_and_a_drop_leaves_the_volume_as_it_was(tmp_path):
    rt, fake = _rt()
    held = {"jobs.xml": b"newer"}
    vol = _volume(fake, held)
    source = _backup(tmp_path, {"jobs.xml": b"<jobs/>"})
    staged = rt.stage_restore(HOME, PIN, source, lambda s: None, lambda: False)
    assert staged.volume == HOME and vol["files"] == {**held, ".liminal-restore/jobs.xml": b"<jobs/>"}
    staged.drop()
    assert vol["files"] == held and vol["folders"] == set()
    staged = rt.stage_restore(HOME, PIN, source, lambda s: None, lambda: False)
    assert staged.replace() == source.stat().st_size
    assert vol["files"] == {"jobs.xml": b"<jobs/>"} and vol["folders"] == set()


def test_a_cancel_while_the_backup_is_read_back_leaves_the_volume_as_it_was(tmp_path):
    rt, fake = _rt()
    held = {"jobs.xml": b"newer"}
    vol = _volume(fake, held)
    source = _backup(tmp_path, {"jobs.xml": b"<jobs/>"})
    said = []

    def cancelled():  # your Cancel lands while its tar reads the backup back, by its order
        return any("-xf" in c["argv"] for c in fake.calls)
    with pytest.raises(Cancelled):
        rt.restore(HOME, PIN, source, said.append, cancelled)
    assert vol["files"] == held and vol["folders"] == set() and "the volume is as it was" in said[-1]


def test_a_step_that_fails_while_the_data_is_replaced_says_where_it_is_and_asked_again_ends(tmp_path):
    rt, fake = _rt()
    vol = _volume(fake, {"jobs.xml": b"newer"})
    source = _backup(tmp_path, {"jobs.xml": b"<jobs/>"})
    _fails_at(fake, "-exec", "mv: cannot move '/v/.liminal-restore/jobs.xml': Permission denied")
    with pytest.raises(Refusal, match="was being replaced by its backup when a step failed") as e:
        rt.restore(HOME, PIN, source, lambda s: None, lambda: False)
    assert "Permission denied" in str(e.value) and ".liminal-restore" in str(e.value) and str(source) in str(e.value)
    assert vol["files"] == {".liminal-restore/jobs.xml": b"<jobs/>"}  # whole, inside the volume
    del fake.before["run"]
    fake.fail.pop("run", None)
    rt.restore(HOME, PIN, source, lambda s: None, lambda: False)  # what was left is taken away first
    assert vol["files"] == {"jobs.xml": b"<jobs/>"} and vol["folders"] == set()
