# Fetching DARPA TC E3 CADETS

There is deliberately no script here. The E3 release lives in a Google Drive
folder linked from `README-E3.md` in `github.com/darpa-i2o/Transparent-Computing`,
and Drive does not serve those files to an unattended downloader. Anything that
claimed to automate this would be a script that silently fetches nothing.

Download by hand:

1. Open the Drive folder linked from that README.
2. From `data/cadets/`, take what corresponds to `ta1-cadets-e3-official`,
   `ta1-cadets-e3-official-1` and `ta1-cadets-e3-official-2`, which the README
   lists among the topics containing good data. It calls them topics, not
   files, and names no filenames or extensions, so match what the folder
   actually holds against that list. Decompress anything that arrives
   compressed or archived; `aetia build` reads an Avro file, not an archive.
3. From `schema/`, take `TCCDMDatum.avsc` only if `aetia build` reports that an
   input is not an Avro object container.

Put them anywhere outside the repository. `.gitignore` excludes only
`*.aetia`, `docs/TCCDMDatum.avsc`, `docs/CDM18.avdl` and
`docs/ta3-java-consumer.tar.gz`; a trace file placed inside the repository is
not ignored and could be committed. Do not commit any of it: it is third-party
data, it is large, and `docs/design.md` section 10 makes the dataset a
documented gate rather than a checked-in fixture.

Then follow `docs/cadets-e3-run.md`.
