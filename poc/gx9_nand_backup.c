/* DC-GX9 v1.5 Read-Only Factory Calibration & NAND Partition Backup PoC (B2)
 *
 * STRICTLY READ-ONLY ON NAND/FLASH/EEPROM:
 *   - Links ONLY gx9_nand_read_logical (0x041ffece). ZERO write/erase symbols.
 *   - Runs in transient RAM (0x04780000); battery pull restores 100% stock.
 *   - Mandatory self-test: reads postboot3 (0x40b80000, 128 KiB) and checks
 *     "LOAD" magic + CRC32 == 0x989b8927 before backing up any calibration area.
 *   - Streams 10 factory-unique P0/P1 partitions (1,920 KiB total) to A:\GX9BKUP.BIN.
 */
#include "../sdk/gx9.h"

#define BKUP_MAGIC          0x42395847u /* "GX9B" */
#define BKUP_VER            1u
#define BKUP_PART_COUNT     10u
#define BKUP_CHUNK_SZ       4096u
#define POSTBOOT3_MAGIC     0x44414f4cu /* "LOAD" */
#define POSTBOOT3_SIZE      0x00020000u /* 128 KiB */
#define POSTBOOT3_CRC32     0x989b8927u /* Verified against decoded_v15/postboot3.bin */
#define BKUP_PATH_SD        "A:\\GX9BKUP.BIN"

extern u32 __bss_start[];
extern u32 __bss_end[];

typedef struct {
    char name[12];
    u32  logical_addr;
    u32  size;
    u32  crc32;
} gx9_bkup_entry_t; /* 24 bytes */

typedef struct {
    u32 magic;
    u32 version;
    u32 part_count;
    u32 postboot3_crc32;
    u32 total_payload_bytes;
    u32 reserved[3];
    gx9_bkup_entry_t entries[BKUP_PART_COUNT];
} gx9_bkup_hdr_t; /* 32 + 240 = 272 bytes */

enum {
    BK_IDLE = 0,
    BK_SELFTEST = 1,
    BK_DUMPING = 2,
    BK_DONE = 3,
    BK_ERR_GATE = 10,
    BK_ERR_SELFTEST = 11,
    BK_ERR_FS = 12,
    BK_ERR_NAND = 13
};

typedef struct {
    u32 magic;           /* "GX9B" */
    u32 stage;           /* BK_* */
    u32 selftest_ok;     /* 1 = postboot3 CRC32 matched 0x989b8927 */
    u32 postboot3_crc32; /* actual CRC32 read from 0x40b80000 */
    u32 parts_done;      /* 0..10 */
    u32 bytes_written;   /* payload bytes written to SD */
    int last_rc;         /* last error/return code */
    u32 task_id;
} gx9_bkup_state_t;

volatile gx9_bkup_state_t g_bkup = { .magic = BKUP_MAGIC };

static u8 g_chunk[BKUP_CHUNK_SZ];
static gx9_bkup_hdr_t g_hdr;
static u32 g_bkup_stack[4096]; /* 16 KiB stack */

static const gx9_bkup_entry_t k_parts[BKUP_PART_COUNT] = {
    { "eep_ow_a",  GX9_NAND_EEP_OW_A_ADDR,  0x00020000u, 0u },
    { "eep_ow_b",  GX9_NAND_EEP_OW_B_ADDR,  0x00020000u, 0u },
    { "eep_adj",   GX9_NAND_EEP_ADJ_ADDR,   0x00020000u, 0u },
    { "eep_fix",   GX9_NAND_EEP_FIX_ADDR,   0x00020000u, 0u },
    { "history",   GX9_NAND_HISTORY_ADDR,   0x00040000u, 0u },
    { "ninsho_db", GX9_NAND_NINSHO_DB_ADDR, 0x000a0000u, 0u },
    { "eep_net_a", GX9_NAND_EEP_NET_A_ADDR, 0x00020000u, 0u },
    { "eep_net_b", GX9_NAND_EEP_NET_B_ADDR, 0x00020000u, 0u },
    { "wifi_info", GX9_NAND_WIFI_INFO_ADDR, 0x00020000u, 0u },
    { "nfc_info",  GX9_NAND_NFC_INFO_ADDR,  0x00020000u, 0u },
};

/* Standard IEEE 802.3 CRC32 (bitwise, zero table/FPU footprint) */
static u32 crc32_update(u32 crc, const u8 *buf, u32 len)
{
    u32 c = ~crc;
    for (u32 i = 0u; i < len; i++) {
        c ^= (u32)buf[i];
        for (u32 b = 0u; b < 8u; b++) {
            c = (c >> 1) ^ (0xedb88320u & (0u - (c & 1u)));
        }
    }
    return ~c;
}

int gx9_backup_run_sync(void)
{
    /* 1. Safety gate: require SD card present, writable, and not recording */
    if (!gx9_st_card_present() || gx9_st_card_protected() || gx9_st_recording()) {
        g_bkup.stage = BK_ERR_GATE;
        g_bkup.last_rc = -1;
        return -1;
    }

    /* 2. Mandatory read-only self-test on postboot3 (0x40b80000, 128 KiB) */
    g_bkup.stage = BK_SELFTEST;
    u32 pb3_crc = 0u;
    for (u32 off = 0u; off < POSTBOOT3_SIZE; off += BKUP_CHUNK_SZ) {
        int rc = gx9_nand_read_logical(GX9_NAND_POSTBOOT3_ADDR + off, g_chunk, BKUP_CHUNK_SZ);
        if (rc != 0) {
            g_bkup.stage = BK_ERR_SELFTEST;
            g_bkup.last_rc = rc;
            return -2;
        }
        if (off == 0u) {
            u32 m = (u32)g_chunk[0] | ((u32)g_chunk[1] << 8) |
                    ((u32)g_chunk[2] << 16) | ((u32)g_chunk[3] << 24);
            if (m != POSTBOOT3_MAGIC) {
                g_bkup.stage = BK_ERR_SELFTEST;
                g_bkup.last_rc = -3;
                return -3;
            }
        }
        pb3_crc = crc32_update(pb3_crc, g_chunk, BKUP_CHUNK_SZ);
        dly_tsk(2u);
    }
    g_bkup.postboot3_crc32 = pb3_crc;
    if (pb3_crc != POSTBOOT3_CRC32) {
        g_bkup.selftest_ok = 0u;
        g_bkup.stage = BK_ERR_SELFTEST;
        g_bkup.last_rc = -4;
        return -4;
    }
    g_bkup.selftest_ok = 1u;

    /* 3. Prepare header & open A:\GX9BKUP.BIN */
    g_bkup.stage = BK_DUMPING;
    g_hdr.magic = BKUP_MAGIC;
    g_hdr.version = BKUP_VER;
    g_hdr.part_count = BKUP_PART_COUNT;
    g_hdr.postboot3_crc32 = pb3_crc;
    g_hdr.total_payload_bytes = 0u;
    g_hdr.reserved[0] = 0u;
    g_hdr.reserved[1] = 0u;
    g_hdr.reserved[2] = 0u;
    for (u32 i = 0u; i < BKUP_PART_COUNT; i++) {
        fw_memcpy(&g_hdr.entries[i], &k_parts[i], sizeof(gx9_bkup_entry_t));
        g_hdr.total_payload_bytes += k_parts[i].size;
    }

    void *fp = fw_fopen(BKUP_PATH_SD, "w");
    if (!fp) {
        g_bkup.stage = BK_ERR_FS;
        g_bkup.last_rc = -5;
        return -5;
    }

    /* Reserve header space at offset 0 (will seek back and finalize CRCs) */
    if (fw_fwrite(&g_hdr, sizeof(g_hdr), fp) != sizeof(g_hdr)) {
        fw_fclose(fp);
        g_bkup.stage = BK_ERR_FS;
        g_bkup.last_rc = -6;
        return -6;
    }

    /* 4. Stream each factory-unique partition read-only -> SD card */
    g_bkup.parts_done = 0u;
    g_bkup.bytes_written = 0u;
    for (u32 i = 0u; i < BKUP_PART_COUNT; i++) {
        u32 base = g_hdr.entries[i].logical_addr;
        u32 sz   = g_hdr.entries[i].size;
        u32 crc  = 0u;

        for (u32 off = 0u; off < sz; off += BKUP_CHUNK_SZ) {
            if (gx9_st_recording() || !gx9_st_card_present()) {
                fw_fclose(fp);
                g_bkup.stage = BK_ERR_GATE;
                g_bkup.last_rc = -7;
                return -7;
            }
            int rc = gx9_nand_read_logical(base + off, g_chunk, BKUP_CHUNK_SZ);
            if (rc != 0) {
                fw_fclose(fp);
                g_bkup.stage = BK_ERR_NAND;
                g_bkup.last_rc = rc;
                return -8;
            }
            crc = crc32_update(crc, g_chunk, BKUP_CHUNK_SZ);
            if (fw_fwrite(g_chunk, BKUP_CHUNK_SZ, fp) != BKUP_CHUNK_SZ) {
                fw_fclose(fp);
                g_bkup.stage = BK_ERR_FS;
                g_bkup.last_rc = -9;
                return -9;
            }
            g_bkup.bytes_written += BKUP_CHUNK_SZ;
            dly_tsk(2u);
        }
        g_hdr.entries[i].crc32 = crc;
        g_bkup.parts_done = i + 1u;
    }

    /* 5. Rewind and write finalized header with per-partition CRC32s */
    if (fw_fseek(fp, 0, 1) != 0 || fw_fwrite(&g_hdr, sizeof(g_hdr), fp) != sizeof(g_hdr)) {
        fw_fclose(fp);
        g_bkup.stage = BK_ERR_FS;
        g_bkup.last_rc = -10;
        return -10;
    }
    fw_fclose(fp);

    g_bkup.stage = BK_DONE;
    g_bkup.last_rc = 0;
    return 0;
}

static void gx9_bkup_task(u32 exinf)
{
    (void)exinf;
    gx9_backup_run_sync();
}

__attribute__((section(".text.entry")))
int gx9_backup_start(void)
{
    for (u32 *p = __bss_start; p < __bss_end; p++) *p = 0u;
    g_bkup.magic = BKUP_MAGIC;
    g_bkup.stage = BK_IDLE;

    T_CTSK pk;
    pk.tskatr  = TA_ACT;
    pk.exinf   = 0u;
    pk.task    = gx9_bkup_task;
    pk.itskpri = 130u;
    pk.stksz   = sizeof(g_bkup_stack);
    pk.stk     = g_bkup_stack;

    int tid = acre_tsk(&pk);
    if (tid > 0) g_bkup.task_id = (u32)tid;
    return tid;
}
