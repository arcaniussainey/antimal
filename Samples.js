/*
    Builds tiny PE-shaped files to run the parser against. These are
    inert: the "code" in them is filler bytes, and there is no entry
    point worth following. We just need headers and section tables which
    look the part.

    Each section is described like so:

        {name: ".text", data: Buffer, characteristics: Number}

    Layout is simplified, ie: raw data is aligned to 0x200 and we make
    no attempt at valid RVAs or an import table.
*/
var ALIGN = 0x200;
var OPT_SIZE = 240; // size of a PE32+ optional header

function align_up(n){
    return Math.ceil(n / ALIGN) * ALIGN;
}

function build_pe(sections, timestamp){
    var headers_size = align_up(0x40 + 4 + 20 + OPT_SIZE + sections.length*40);
    var total = headers_size;
    for (var s of sections){total += align_up(s.data.length)}

    var buf = Buffer.alloc(total);

    buf.write("MZ", 0, "latin1");
    buf.writeUInt32LE(0x40, 0x3C);

    var coff = 0x40 + 4;
    buf.write("PE\0\0", 0x40, "latin1");
    buf.writeUInt16LE(0x8664, coff);                // machine
    buf.writeUInt16LE(sections.length, coff + 2);
    buf.writeUInt32LE(timestamp, coff + 4);
    buf.writeUInt16LE(OPT_SIZE, coff + 16);
    buf.writeUInt16LE(0x0022, coff + 18);

    buf.writeUInt16LE(0x20b, coff + 20);            // optional header magic

    var table = coff + 20 + OPT_SIZE;
    var raw = headers_size;

    for (var i = 0; i < sections.length; i++){
        var off = table + i*40;
        buf.write(sections[i].name, off, 8, "latin1");
        buf.writeUInt32LE(sections[i].virtualSize || sections[i].data.length, off + 8);
        buf.writeUInt32LE(sections[i].data.length, off + 16);
        buf.writeUInt32LE(sections[i].data.length ? raw : 0, off + 20);
        buf.writeUInt32LE(sections[i].characteristics, off + 36);

        sections[i].data.copy(buf, raw);
        raw += align_up(sections[i].data.length);
    }

    return buf;
}


// we want the same data every time for testing, hence our own seeded PRNG
function mulberry32(seed){
    return function(){
        seed = (seed + 0x6D2B79F5) | 0;
        var t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    }
}

// uniformly random bytes, roughly 8 bits of entropy per byte
function random_bytes(n, seed){
    var rand = mulberry32(seed);
    var out = Buffer.alloc(n);
    for (var i = 0; i < n; i++){out[i] = Math.floor(rand() * 256)}
    return out;
}

// a limited alphabet, so it looks like ordinary text or a table of small values
function plain_bytes(n, seed){
    var rand = mulberry32(seed);
    var out = Buffer.alloc(n);
    for (var i = 0; i < n; i++){out[i] = 0x61 + Math.floor(rand() * 12)}
    return out;
}

var CODE = 0x60000020;   // code | execute | read
var DATA = 0xC0000040;   // initialized data | read | write
var RDATA = 0x40000040;  // initialized data | read
var RWX = 0xE0000020;

function benign_sample(){
    return build_pe([
        {name: ".text", data: plain_bytes(2048, 1), characteristics: CODE},
        {name: ".rdata", data: plain_bytes(1024, 2), characteristics: RDATA},
        {name: ".data", data: plain_bytes(512, 3), characteristics: DATA}
    ], 1650000000);
}

// representative of a packed section (not actual code)
function packed_sample(){
    return build_pe([
        {name: "UPX0", data: Buffer.alloc(0), virtualSize: 0x10000, characteristics: RWX},
        {name: "UPX1", data: random_bytes(4096, 4), characteristics: RWX},
        {name: ".rsrc", data: plain_bytes(512, 5), characteristics: RDATA}
    ], 0);
}

module.exports = {
    build_pe,
    benign_sample,
    packed_sample,
    random_bytes,
    plain_bytes
}
