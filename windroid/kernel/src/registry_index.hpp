#pragma once
// The registry's journal and its index.
//
// The journal is the one truth about what has been changed: a list of records that is only ever added to (registry.cpp).
// A drive that has its apps installed has 30,000 of them, and a process that did them all again when it starts took a
// tenth of a second for it. The index says what the records up to some point come to, as a tree like the registry's own:
// per key the values that were set or deleted, the keys that were made or deleted. A process maps the file, and looks into
// it where it reads a key; from that point on it goes on with the records.
//
// The index can be thrown away at any moment, and is made anew then. So nothing depends on when somebody dies: it is
// written beside the old one and renamed when it is whole; the journal is not touched. Other programs that read or
// rewrite the journal (crates/w10m-pack, crates/w10m-image) need not know of it: it is good only for a journal that begins
// with the very bytes it was made from.
#include <functional>
#include <string>
#include <vector>

#include "nt.hpp"

namespace pn::regjournal {

enum Op : u32 {
    kCreateKey = 1, kDeleteKey = 2, kSetValue = 3, kDeleteValue = 4, kRenameKey = 5,
    kCompacted = 6,  // the first record of a journal that compact_journal wrote; type: its size then
    kLoadHive = 7, kUnloadHive = 8,  // name: the hive's file, type: hive_mark() of it
    kSetSecurity = 9,  // data: the descriptor. One that a key is made with is the data of kCreateKey
    kTogether = 10,  // type: how many bytes of records after it count only together, a transaction's
    kVolatile = 0x100,  // a flag: counts only in the session it is from
};

// u32 op, u32 type, u32 key bytes, key, u32 name bytes, name, u32 data bytes, data
struct Record {
    u64 at = 0;
    u32 op = 0, type = 0;
    std::u16string key, name;
    const u8* data = nullptr;
    u32 size = 0;
};
// Reads the record at `at`, and sets it to the next one's place. False if there is no whole one, or if it begins a
// transaction that is not all there: the process, or the session, died while it wrote.
bool next(const u8* journal, u64 size, u64& at, Record& r);

}  // namespace pn::regjournal

namespace pn::index {

// ---- the file ----
// Everything is found by its distance from the beginning, 0 is nothing. A text or data is its size in bytes, u32, and
// the bytes. What is there several times, like most descriptors, is there once.

struct Value {
    u32 name, type, data;
};
struct Key {
    u32 name;
    u32 below;   // the name, in upper case, of the key it changes: the hive's, or one that the kernel makes itself
    u32 flags;   // Flags
    u32 cls, made_with;  // if it is made: its class and descriptor
    u32 security;        // one that it was given later
    u32 values, value_count;        // Value[]: set, those that are new in the order in which they came
    u32 no_values, no_value_count;  // u32[], names in upper case: deleted, before the others are set
    u32 kids, kid_count;            // Key[], sorted by name
    u32 no_kids, no_kid_count;      // u32[], names in upper case: what was there is not there any more, or has another name
};
enum Flags : u32 { kMade = 1, kLink = 2, kIsVolatile = 4 };  // kMade: if there is nothing below, it is new
struct Hive {
    u32 file;  // on the host, UTF-8
    u32 mark;  // hive_mark()
    u32 at;    // the key it is loaded at, 0 if it is not
    u32 root;  // Key
};
struct Tree {
    u32 root;  // Key, \REGISTRY
    u32 hives, hive_count;  // Hive[]: those that programs have loaded, also those that are not loaded now
};
struct Header {
    char magic[8];
    u64 size;        // of the file
    u64 sum;         // of what follows
    u64 session;     // it was made in
    u64 environment; // see Input
    u64 covers;      // how much of the journal is in it
    u64 journal_sum; // of that
    u64 time;        // when: the last change of the keys in it, which the journal does not say
    // What counts in every session, and what counts in this one, with what is volatile.
    Tree lasting, of_session;
};
constexpr char kMagic[8] = {'P', 'N', 'T', 'I', 'N', 'D', 'X', '1'};

u64 sum(const u8* p, u64 size);

// ---- making it ----

// A hive that is there without a record.
struct Mount {
    std::u16string key;
    std::string file;
    u32 mark;
    bool kept;  // also when it is unloaded
};
struct Input {
    const u8* journal;
    u64 size;
    u64 session, session_start;  // records before session_start are of earlier sessions
    u64 environment;             // what else it depends on: which drive, which mounts
    std::vector<Mount> mounts;
    std::function<std::string(const std::u16string&)> host_file;  // of a hive's file; empty if there is none
};
struct Made {
    std::vector<u8> file;
    size_t records = 0, keys = 0;
};
Made make(const Input& in);

}  // namespace pn::index
