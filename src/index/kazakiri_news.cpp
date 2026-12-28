#include "index/kazakiri.hpp"

#include "index/esper.hpp"
#include "index/perfect_memory.hpp"
#include "index/pilgrimage.hpp"
#include "index/walking_church.hpp"

namespace index {

uint64_t kazakiri_key(const LateranHandle &h) { return static_cast<uint64_t>(h.fs) << 32 | h.id; }

namespace {

uint64_t text_key(const Place &p, const char *end) {
    uint64_t sum = 14695981039346656037ull ^ (p.layered ? mount_of(p.mount).layers : 0); // (FNV-1a)
    for (const char *c = p.text; c != end && *c != 0; ++c) sum = (sum ^ static_cast<uint8_t>(*c)) * 1099511628211ull;
    return sum | 1ull << 63;
}
// (kazakiri_key() of nothing is 0, and nobody can watch that.)
bool watched(const LateranHandle &h) { return h.fs != 0 && kazakiri_cares(kazakiri_key(h)); }

// Where a thing with a number is by now, and what it is called there: p->up and p->text. False: nowhere.
bool find_name(Place *p) {
    LateranHandle dir;
    if (p->up.fs != 0) { // a file: by the name it was found by, if it still has that one
        LateranEntry st;
        if (lateran_lookup(p->up, p->text, &st) && st.handle == p->at) return true;
        if (!lateran_moved_to(p->at, &dir)) return false;
    } else if (!lateran_above(p->at, &dir)) { // a directory has one name, and that is in the one above
        return false;
    }
    char called[kPlaceText];
    if (!lateran_called(dir, p->at, called)) return false;
    p->up = dir;
    __builtin_memcpy(p->text, called, sizeof(called));
    return true;
}

// What has no number: the directory is what its path says up to the last name.
void tell_by_text(const Place &what, bool itself, uint32_t mask, uint32_t cookie) {
    const char *name = what.text;
    for (const char *p = what.text; *p != 0; ++p)
        if (*p == '/') name = p + 1;
    const uint64_t dir = name == what.text ? 0 : text_key(what, name - 1 != what.text || what.layered ? name - 1 : name);
    kazakiri_tell(itself ? text_key(what, nullptr) : 0, dir, name, mask, cookie);
}

} // namespace

void kazakiri_at(const Place &what, uint32_t mask) {
    if (!kazakiri_any()) return;
    if (!what.numbered()) return tell_by_text(what, true, mask, 0);
    Place now = what;
    bool called;
    {
        const FoliosOnTheSpot here; // (else it would be told of another place, or not at all)
        const LateranSection section;
        LateranHandle moved;
        // (Most of what is done is done where nobody watches: then it is not worth looking for the name.)
        if (!watched(what.at) && !watched(what.up) &&
            !((what.up.fs != 0 ? lateran_moved_to(what.at, &moved) : lateran_above(what.at, &moved)) && watched(moved))) return;
        called = find_name(&now);
    }
    kazakiri_tell(kazakiri_key(now.at), now.up.fs != 0 ? kazakiri_key(now.up) : 0, now.text, mask, 0, !called);
}

uint64_t kazakiri_key(const Place &p) { return p.at.fs != 0 ? kazakiri_key(p.at) : text_key(p, nullptr); }

void kazakiri_notify(const Found &what, uint32_t mask, uint32_t cookie) {
    if (!kazakiri_any()) return;
    if ((mask & (IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO)) == 0) return kazakiri_at(what.place, mask);
    if (!what.place.numbered()) return tell_by_text(what.place, false, mask, cookie);
    const LateranHandle &dir = what.place.up.fs != 0 ? what.place.up : what.dir.handle;
    if (dir.fs != 0) kazakiri_tell(0, kazakiri_key(dir), what.place.text, mask, cookie);
}

void kazakiri_itself(const Found &what, uint32_t mask) {
    if (kazakiri_any()) kazakiri_tell(kazakiri_key(what.place), 0, "", mask);
}

void kazakiri_through(const Genten &f, uint32_t mask) {
    if (!kazakiri_any() || (f.place.mount == 0 && f.place.text[0] == 0)) return; // (nobody watches, or it has no place)
    kazakiri_at(f.place, f.is_dir ? mask | IN_ISDIR : mask);
}

KazakiriLast::KazakiriLast(const Found &was) {
    if (!kazakiri_any() || !was.there) return;
    const uint64_t key = kazakiri_key(was.place);
    if (!kazakiri_cares(key)) return;
    if (was.place.at.fs == 0) gone_ = key;
    else if (lateran_handle_dup(was.place.at)) kept_ = was.place.at;
}
void KazakiriLast::let_go() {
    if (kept_.fs != 0) lateran_handle_close(kept_);
    if (gone_ != 0) kazakiri_gone(gone_);
    kept_ = {};
    gone_ = 0;
}

} // namespace index
