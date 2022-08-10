/*
    PE HEADER LAYOUT

    For now we only need to parse enough of the PE to get to its sections.
    Everything is little endian.

        offset 0x00   "MZ"                     (DOS header)
        offset 0x3C   e_lfanew, uint32         (where the PE header starts)

        at e_lfanew:
        =========================================
        | "PE\0\0"            4 bytes           |
        | COFF header        20 bytes           |
        | optional header    SizeOfOptionalHeader bytes
        | section table      40 bytes * NumberOfSections
        =========================================

    The section table is the useful bit. Each entry says where a chunk
    of the file lands in memory, how big it is, and what it's allowed
    to do (read / write / execute), ie:

        {
            name: ".text",
            virtualSize: Number,
            rawSize: Number,
            rawOffset: Number,
            characteristics: Number,
            entropy: Number   (we add this, it isn't in the file)
        }

    Notably the optional header is NOT parsed beyond its magic number.
    We only need its size to find the section table.
*/
var IMAGE_SCN_CNT_CODE = 0x20;
var IMAGE_SCN_MEM_EXECUTE = 0x20000000;
var IMAGE_SCN_MEM_WRITE = 0x80000000;

class Parser {
    constructor(buffer){
        this.buf = buffer;
    }

    // return null if we can't parse this as a PE
    parse(){
        var buf = this.buf;
        if (buf.length < 0x40){return null}
        if (buf.toString("latin1", 0, 2) !== "MZ"){return null}

        var pe_off = buf.readUInt32LE(0x3C);
        if (pe_off + 24 > buf.length){return null}
        if (buf.toString("latin1", pe_off, pe_off+4) !== "PE\0\0"){return null}

        var coff = pe_off + 4;
        var num_sections = buf.readUInt16LE(coff + 2);
        var opt_size = buf.readUInt16LE(coff + 16);

        var opt = coff + 20;
        if (opt_size < 2 || opt + opt_size > buf.length){return null}
        var magic = buf.readUInt16LE(opt);
        if (magic !== 0x10b && magic !== 0x20b){return null}

        var ret = {
            magic: magic,
            machine: buf.readUInt16LE(coff),
            timestamp: buf.readUInt32LE(coff + 4),
            characteristics: buf.readUInt16LE(coff + 18),
            sections: []
        };

        var sec_table = coff + 20 + opt_size;
        if (sec_table + num_sections*40 > buf.length){return null}

        for (var i = 0; i < num_sections; i++){
            var off = sec_table + i*40;
            var sec = {
                name: this._cstring(off, 8),
                virtualSize: buf.readUInt32LE(off + 8),
                rawSize: buf.readUInt32LE(off + 16),
                rawOffset: buf.readUInt32LE(off + 20),
                characteristics: buf.readUInt32LE(off + 36)
            };

            // a section claiming to refer to bytes which don't exist isn't empty
            if (sec.rawSize && (sec.rawOffset < sec_table + num_sections*40 ||
                sec.rawOffset + sec.rawSize > buf.length)){return null}
            sec.virtualAddress = buf.readUInt32LE(off+12);
            sec.entropy = this._sectionEntropy(sec);
            ret.sections.push(sec);
        }

        return ret;
    }

    // 8 chars, padded with null chars if the name is shorter
    _cstring(off, max){
        var end = off;
        while (end < off + max && this.buf[end] !== 0){end++}
        return this.buf.toString("latin1", off, end);
    }

    /*
        Shannon entropy of a section's raw bytes, in bits per byte.

            H = -sum( p(b) * log2(p(b)) ) over every byte value b

        Text sits around 4-5, ordinary machine code around 5-6.5, and
        compressed or encrypted data gets close to 8, since every byte
        value is about equally likely. A section that high usually
        means something has been packed.
    */
    _sectionEntropy(sec){
        var end = sec.rawOffset + sec.rawSize;
        if (sec.rawSize === 0 || end > this.buf.length){return 0}

        var counts = new Array(256).fill(0);
        for (var i = sec.rawOffset; i < end; i++){
            counts[this.buf[i]]++;
        }

        var h = 0;
        for (var b = 0; b < 256; b++){
            if (counts[b] === 0){continue}
            var p = counts[b] / sec.rawSize;
            h -= p * Math.log2(p);
        }

        return h;
    }
}

module.exports = {
    Parser,
    IMAGE_SCN_CNT_CODE,
    IMAGE_SCN_MEM_EXECUTE,
    IMAGE_SCN_MEM_WRITE
}
