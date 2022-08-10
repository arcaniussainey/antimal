var P = require("./Parser.js");

/*
    Each rule is a name, a weight, and a test that takes the parsed
    header and returns a list of reasons it fired (empty if it didn't).

    Weights are guesses. We have no labelled data yet so there's nothing
    to fit them against, they're just ordered by how suspicious we'd
    find each thing on its own. A single rule firing shouldn't be a
    verdict, plenty of legitimate software is packed or has odd sections.
*/
var KNOWN_NAMES = [".text", ".data", ".rdata", ".rsrc", ".reloc", ".idata", ".edata", ".pdata", ".bss", ".tls"];

var rules = [
    {
        name: "writable+executable section",
        weight: 3,
        test: function(pe){
            return pe.sections
                .filter(s => (s.characteristics & P.IMAGE_SCN_MEM_EXECUTE) && (s.characteristics & P.IMAGE_SCN_MEM_WRITE))
                .map(s => s.name);
            // code that can rewrite itself is what unpackers do, but so do some JITs
        }
    },
    {
        name: "high entropy section",
        weight: 3,
        test: function(pe){
            return pe.sections
                .filter(s => s.entropy > 7.2)
                .map(s => s.name + " (" + s.entropy.toFixed(2) + ")");
        }
    },
    {
        name: "nonstandard section name",
        weight: 1,
        test: function(pe){
            return pe.sections
                .filter(s => KNOWN_NAMES.indexOf(s.name) === -1)
                .map(s => JSON.stringify(s.name));
        }
    },
    {
        name: "empty on disk, large in memory",
        weight: 2,
        // room for something to unpack itself into
        test: function(pe){
            return pe.sections
                .filter(s => s.rawSize === 0 && s.virtualSize > 0x1000)
                .map(s => s.name);
        }
    },
    {
        name: "zeroed timestamp",
        weight: 1,
        test: function(pe){
            return pe.timestamp === 0 ? ["timestamp is 0"] : [];
        }
    }
];

/*
    The raw sizes refer to ranges on disk, NOT the ranges in memory.
    Ie [a,b) overlaps [c,d) iff a < d and c < b.
    Empty sections don't actually refer to any bytes.
*/
rules.push({
    name: "overlapping raw sections",
    weight: 2,
    test: function(pe){
        var hits = [];
        for (var i=0; i<pe.sections.length; i++){
            var a = pe.sections[i];
            if (!a.rawSize){continue}
            for (var j=i+1; j<pe.sections.length; j++){
                var b = pe.sections[j];
                if (!b.rawSize){continue}
                if (a.rawOffset < b.rawOffset+b.rawSize && b.rawOffset < a.rawOffset+a.rawSize){
                    hits.push(a.name + " / " + b.name);
                }
            }
        }
        return hits;
    }
});

function score(pe){
    var total = 0;
    var findings = [];

    for (var i = 0; i < rules.length; i++){
        var hits = rules[i].test(pe);
        if (hits.length === 0){continue}

        total += rules[i].weight;
        findings.push({rule: rules[i].name, weight: rules[i].weight, detail: hits});
    }

    return {score: total, findings: findings};
}

module.exports = {
    score,
    rules
}
