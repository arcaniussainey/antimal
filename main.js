var Parser = require("./Parser.js").Parser;
var Heuristics = require("./Heuristics.js");
var Samples = require("./Samples.js");

function report(label, buf){
    var pe = new Parser(buf).parse();
    console.log("== " + label + " (" + buf.length + " bytes)");

    if (pe === null){
        console.log("   not a PE file");
        return;
    }

    for (var s of pe.sections){
        console.log("   " + s.name.padEnd(8) + " raw=" + String(s.rawSize).padStart(5) + "  entropy=" + s.entropy.toFixed(2));
    }

    var result = Heuristics.score(pe);
    console.log("   score: " + result.score);
    for (var f of result.findings){
        console.log("     +" + f.weight + " " + f.rule + ": " + f.detail.join(", "));
    }
}

if (process.argv.length > 2){
    var fs = require('fs');
    for (var i=2; i<process.argv.length; i++){
        try {
            report(process.argv[i],fs.readFileSync(process.argv[i]));
        } catch (e){console.error(e.message); process.exitCode = 1;}
    }
} else {
report("benign", Samples.benign_sample());
report("packed-looking", Samples.packed_sample());
report("garbage", Samples.random_bytes(256, 9));

// should be a file we reject rather than crash on: truncate a good sample
report("truncated", Samples.benign_sample().subarray(0, 0x60));

report("missing raw bytes", Samples.benign_sample().subarray(0, 1024));


var overlap = Samples.benign_sample();
var table = 0x40 + 24 + 240;
overlap.writeUInt32LE(overlap.readUInt32LE(table+20),table+40+20);
report("overlapping sections",overlap);

}
