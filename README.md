# PE Triage

This is a bit of an exploratory on PE files, and what info we can get about a program without actually executing it. For now I'd like to parse out the sections, get some properties of the data within them, and give each file a numerical value based on some of those properties.

## Using The Project

```
node main.js
```

There isn't a way to point it at a file yet. `Samples.js` builds a few inert PE-shaped buffers (just headers and filler bytes, nothing that would run) and `main.js` reports on each.

## Making The Project

Before we consider the actual contents of a section, we can get quite a bit of info about it from the section table. Ie: we have the size of the section on disk, the size in memory, what portion of the file belongs to it, and the flags for what we can do to it.

There are a couple of interesting properties here. We can have a section which is both writeable and executable (something we'd expect of some unpackers), and we can have a section with high entropy. Consider the latter in terms of a distribution of bytes: the more uniform it is, the closer we'll get to 8 bits of entropy per byte. Compression/encryption tend to do this, but we don't necessarily know WHY the data has high entropy.

Neither is proof. Games ship packed binaries, JITs want RWX memory, and installers are full of compressed data. So rather than a yes/no, each rule adds some weight to a score, and the interesting part is which rules fired together.

The rules in `Heuristics.js` are a list of `{name, weight, test}` objects so adding another doesn't mean touching the others.

### What's not here yet

- Weights that mean anything. Right now they're guesses, they should be fit against labelled samples.
- Imports. Which API functions a file pulls in is probably the strongest signal we're not using.
- Reading real files from disk, and ELF.
- The optional header beyond its magic number.


We can now pass paths to `node main.js` to read the headers from other files. Nothing in the file is executed. An invalid header is distinct from a header which has some odd sections, and the score only pertains to the latter.
