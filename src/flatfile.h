// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_FLATFILE_H
#define BITCOIN_FLATFILE_H

#include <atomic>
#include <stdint.h>
#include <string>
#include <utility>

#include <fs.h>
#include <serialize.h>

struct FlatFilePos
{
    int nFile;
    unsigned int nPos;

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(VARINT(nFile, VarIntMode::NONNEGATIVE_SIGNED));
        READWRITE(VARINT(nPos));
    }

    FlatFilePos() : nFile(-1), nPos(0) {}

    FlatFilePos(int nFileIn, unsigned int nPosIn) :
        nFile(nFileIn),
        nPos(nPosIn)
    {}

    friend bool operator==(const FlatFilePos &a, const FlatFilePos &b) {
        return (a.nFile == b.nFile && a.nPos == b.nPos);
    }

    friend bool operator!=(const FlatFilePos &a, const FlatFilePos &b) {
        return !(a == b);
    }

    void SetNull() { nFile = -1; nPos = 0; }
    bool IsNull() const { return (nFile == -1); }

    std::string ToString() const;
};

/**
 * FlatFileSeq represents a sequence of numbered files storing raw data. This class facilitates
 * access to and efficient management of these files.
 */
class FlatFileSeq
{
private:
    const fs::path m_dir;
    const char* const m_prefix;
    const size_t m_chunk_size;

public:
    /**
     * Constructor
     *
     * @param dir The base directory that all files live in.
     * @param prefix A short prefix given to all file names.
     * @param chunk_size Disk space is pre-allocated in multiples of this amount.
     */
    FlatFileSeq(fs::path dir, const char* prefix, size_t chunk_size);

    /** Get the name of the file at the given position. */
    fs::path FileName(const FlatFilePos& pos) const;

    /** Open a handle to the file at the given position. */
    FILE* Open(const FlatFilePos& pos, bool read_only = false);

    /**
     * Allocate additional space in a file after the given starting position. The amount allocated
     * will be the minimum multiple of the sequence chunk size greater than add_size.
     *
     * @param[in] pos The starting position that bytes will be allocated after.
     * @param[in] add_size The minimum number of bytes to be allocated.
     * @param[out] out_of_space Whether the allocation failed due to insufficient disk space.
     * @return The number of bytes successfully allocated.
     */
    size_t Allocate(const FlatFilePos& pos, size_t add_size, bool& out_of_space);

    /**
     * Commit a file to disk, and optionally truncate off extra pre-allocated bytes if final.
     *
     * @param[in] pos The first unwritten position in the file to be flushed.
     * @param[in] finalize True if no more data will be written to this file.
     * @return true on success, false on failure.
     */
    bool Flush(const FlatFilePos& pos, bool finalize = false);
};

/**
 * emercoin: slot of FlatFileCache. It fits into a single atomic 64-bit word, so one CAS
 * checks the file number and takes the link. All zeros mean an empty slot.
 */
struct FlatFileSlot
{
    int32_t fd;          // Windows: HANDLE, it has only 32 significant bits
    uint32_t file : 20;  // number of the file
    uint32_t links : 12; // readers using fd right now, at most one per thread
};
static_assert(sizeof(FlatFileSlot) == 8, "FlatFileSlot must fit into a 64-bit word");

/**
 * emercoin: read-only file for FlatFileReader, got from FlatFileCache.
 * It is either linked from a slot of the cache, or own: closed by the destructor.
 */
class FlatFileHandle
{
private:
    int32_t m_fd;                      // -1: no file
    std::atomic<FlatFileSlot>* m_slot; // nullptr: own file

public:
    explicit FlatFileHandle(int32_t fd = -1, std::atomic<FlatFileSlot>* slot = nullptr) : m_fd(fd), m_slot(slot) {}
    FlatFileHandle(FlatFileHandle&& other) : m_fd(other.m_fd), m_slot(other.m_slot) { other.m_fd = -1; other.m_slot = nullptr; }
    FlatFileHandle& operator=(FlatFileHandle&&) = delete;
    ~FlatFileHandle();

    bool IsNull() const { return m_fd == -1; }

    /** Read up to size bytes from offset. Returns the quantity read; less than size at EOF or error. */
    size_t ReadAt(char* buf, size_t size, uint64_t offset) const;
};

/**
 * emercoin: lock-free cache of files open for reading, so there is no open/close per each small read.
 * A file has the only slot: its number modulo SLOTS, so neighbour files never evict each other.
 * A slot in use is never evicted: the reader which needs it for another file opens own one.
 * An unused file stays open, until somebody needs its slot.
 */
class FlatFileCache
{
private:
    static const unsigned int SLOTS = 16;
    FlatFileSeq (*const m_seq)(); // called only to open a file: it builds the path
    std::atomic<FlatFileSlot> m_slots[SLOTS];

public:
    explicit FlatFileCache(FlatFileSeq (*seq)());
    ~FlatFileCache() { CloseUnused(); }
    FlatFileCache(const FlatFileCache&) = delete;
    FlatFileCache& operator=(const FlatFileCache&) = delete;

    /** Get the file for reading; IsNull() on error. */
    FlatFileHandle Open(const FlatFilePos& pos);

    /** Close all files which have no readers, e.g. before the files are removed. */
    void CloseUnused();
};

/**
 * emercoin: input stream over a FlatFileHandle, with its own position and buffer.
 * The buffer lives as long as the reader, so data appended to the file is never missed.
 */
class FlatFileReader
{
private:
    const FlatFileHandle m_handle;
    const int m_type;
    const int m_version;
    uint64_t m_pos;         // file offset of the next byte to read
    uint64_t m_buf_pos = 0; // file offset of m_buf[0]
    size_t m_buf_len = 0;
    char m_buf[4096];       // header and usual tx fit into a single read

public:
    FlatFileReader(FlatFileHandle handle, uint64_t pos, int type, int version) :
        m_handle(std::move(handle)), m_type(type), m_version(version), m_pos(pos) {}
    FlatFileReader(const FlatFileReader&) = delete;
    FlatFileReader& operator=(const FlatFileReader&) = delete;

    bool IsNull() const { return m_handle.IsNull(); }
    int GetType() const { return m_type; }
    int GetVersion() const { return m_version; }

    /** Skip bytes; nothing is read from disk. */
    void ignore(size_t size) { m_pos += size; }

    /** Throws std::ios_base::failure, if can't read all size bytes. */
    void read(char* dst, size_t size);

    template <typename T>
    FlatFileReader& operator>>(T&& obj)
    {
        ::Unserialize(*this, obj);
        return *this;
    }
};

#endif // BITCOIN_FLATFILE_H
