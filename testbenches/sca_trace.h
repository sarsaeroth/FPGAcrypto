// Shared by the simulated side-channel harnesses (tvla_aes.cpp, cpa_aes.cpp): per-cycle
// Hamming-distance leakage of every internal signal of a Verilator model built with
// --public-flat-rw. Top-level ports are excluded (see tvla_aes.cpp for why).
// Include after the model's header and verilated_syms.h; define SCA_TOP_SCOPE to the top
// module's instance name (default "aes").
#pragma once
#include "verilated.h"
#include "verilated_syms.h"
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#ifndef SCA_TOP_SCOPE
#define SCA_TOP_SCOPE "aes"
#endif

struct Signal {
    std::string name;
    const uint8_t *data;
    size_t bytes;
    size_t offset;  // into the snapshot buffer, 8-byte aligned
};

// Internal signals: every non-parameter variable, except the ports of the top module.
static std::vector<Signal> collect_signals(size_t *total_bytes) {
    std::vector<Signal> sigs;
    size_t off = 0;
    const VerilatedScopeNameMap *scopes = Verilated::scopeNameMap();
    // Port names, from the TOP scope (inside `aes`, an output reg is not tagged as a port).
    std::vector<std::string> ports;
    for (const auto &sp : *scopes) {
        std::string scope = sp.first;
        if ((scope == "TOP" || scope == "TOP.TOP") && sp.second->varsp())
            for (const auto &vp : *sp.second->varsp()) ports.push_back(vp.first);
    }
    for (const auto &sp : *scopes) {
        std::string scope = sp.first;
        if (scope.compare(0, 4, "TOP.") == 0) scope = scope.substr(4);
        const VerilatedVarNameMap *vars = sp.second->varsp();
        if (!vars || scope == "TOP") continue;  // the TOP scope holds only port copies
        bool top = scope == SCA_TOP_SCOPE;
        for (const auto &vp : *vars) {
            const VerilatedVar &v = vp.second;
            if (v.isParam() || !v.datap()) continue;
            int dir = v.vldir();
            if (top && (dir == VLVD_IN || dir == VLVD_OUT || dir == VLVD_INOUT)) continue;
            if (top && std::find(ports.begin(), ports.end(), vp.first) != ports.end()) continue;
            size_t bytes = v.totalSize();
            if (bytes == 0) continue;
            Signal s;
            s.name = scope + "." + vp.first;
            s.data = static_cast<const uint8_t *>(v.datap());
            s.bytes = bytes;
            s.offset = off;
            off += (bytes + 7) & ~size_t(7);
            sigs.push_back(s);
        }
    }
    *total_bytes = off;
    return sigs;
}

static void snapshot(const std::vector<Signal> &sigs, std::vector<uint64_t> &buf) {
    uint8_t *base = reinterpret_cast<uint8_t *>(buf.data());
    for (const Signal &s : sigs) memcpy(base + s.offset, s.data, s.bytes);
}

static int hd(const Signal &s, const std::vector<uint64_t> &a, const std::vector<uint64_t> &b) {
    size_t w0 = s.offset / 8, nw = (s.bytes + 7) / 8;
    int h = 0;
    for (size_t i = 0; i < nw; i++) h += __builtin_popcountll(a[w0 + i] ^ b[w0 + i]);
    return h;
}


// Data pointer and size of variable `name` in scope `scope` (e.g. "aes", "aes.u_lane_a"),
// or nullptr. Needs --public-flat-rw; writing through it models a fault in that signal.
static void *find_var(const std::string &scope, const std::string &name, size_t *bytes = nullptr) {
    for (const auto &sp : *Verilated::scopeNameMap()) {
        std::string s = sp.first;
        if (s.compare(0, 4, "TOP.") == 0) s = s.substr(4);
        if (s != scope || !sp.second->varsp()) continue;
        for (const auto &vp : *sp.second->varsp())
            if (vp.first == name) {
                if (bytes) *bytes = vp.second.totalSize();
                return vp.second.datap();
            }
    }
    return nullptr;
}
