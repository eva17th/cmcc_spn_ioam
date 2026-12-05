---------------------------------------------------------------------------
-- spn_ioam.lua -- SPN In-Band OAM (IOAM) dissector
--
-- Spec: China Mobile SPN generic technical requirements, 5.4.2.2
--   MPLS label stack | guidance label FII (default 12 / 0xC) | FIH (32bit) | payload
--
--   FII (RFC 3032 layout): Label(20) | TC(3) | S(1) | TTL(8)
--   FIH: bit31..12 Flow ID | bit11 L | bit10 D | bit9 R | bit8 S/R | bit7..0 Type
--        Type 0x01 basic detection, no extension header
--        Type 0x02 optional per-hop, no extension header
--        Type 0x03..0xFF reserved for extension
--
-- Tree layout: MPLS labels, IOAM (FIH) and payload items are siblings.
--
-- Install: copy to the personal Lua plugins folder, then reload Lua plugins.
-- Test: tshark -X lua_script:spn_ioam.lua -r xxx.pcapng -V
-- Filter: spn_ioam.fih.flowid == 721153
---------------------------------------------------------------------------

local PROTO_NAME = "SPN In-Band OAM (IOAM)"

local spn_ioam  = Proto("spn_ioam", PROTO_NAME)
local spn_stack = Proto("spn_ioam_stack", "SPN In-Band OAM (MPLS entry)")

-- ---------------------------------------------------------------- preferences
spn_ioam.prefs.guidance_label = Pref.uint("guidance_label", 12,
        "IOAM guidance label (FII) value, default 12 (0xC); reload Lua plugins after changing")

spn_ioam.prefs.ethertype_override = Pref.bool("ethertype_override", false,
        "Take over ethertype 0x8847 (MPLS) and parse the label stack in this dissector; " ..
        "disabled by default (built-in MPLS dissector + mpls.label table registration)")

-- ---------------------------------------------------------------- fields
local f_mpls_raw = ProtoField.uint32("spn_ioam.mpls",       "MPLS Label", base.HEX)
local f_mpls_lab = ProtoField.uint32("spn_ioam.mpls.label", "Label",      base.DEC, nil, 0xFFFFF000)
local f_mpls_tc  = ProtoField.uint32("spn_ioam.mpls.tc",    "TC",         base.DEC, nil, 0x00000E00)
local f_mpls_s   = ProtoField.uint32("spn_ioam.mpls.s",     "S",          base.DEC, nil, 0x00000100)
local f_mpls_ttl = ProtoField.uint32("spn_ioam.mpls.ttl",   "TTL",        base.DEC, nil, 0x000000FF)

local f_fii       = ProtoField.uint32("spn_ioam.fii",       "FII",   base.HEX)
local f_fii_label = ProtoField.uint32("spn_ioam.fii.label", "Label", base.DEC, nil, 0xFFFFF000)
local f_fii_tc    = ProtoField.uint32("spn_ioam.fii.tc",    "TC",    base.DEC, nil, 0x00000E00)
local f_fii_s     = ProtoField.uint32("spn_ioam.fii.s",     "S",     base.DEC, nil, 0x00000100)
local f_fii_ttl   = ProtoField.uint32("spn_ioam.fii.ttl",   "TTL",   base.DEC, nil, 0x000000FF)

local f_fih     = ProtoField.uint32("spn_ioam.fih",      "FIH",     base.HEX)
local f_flowid  = ProtoField.uint32("spn_ioam.fih.flowid","Flow ID", base.DEC, nil, 0xFFFFF000)
local f_lflag   = ProtoField.uint32("spn_ioam.fih.l_flag","L Flag (Loss)",     base.DEC, nil, 0x00000800)
local f_dflag   = ProtoField.uint32("spn_ioam.fih.d_flag","D Flag (Delay)",    base.DEC, nil, 0x00000400)
local f_rbit    = ProtoField.uint32("spn_ioam.fih.r",     "R (Reserved)",     base.DEC, nil, 0x00000200)
local f_srbit   = ProtoField.uint32("spn_ioam.fih.sr",    "S/R (Bottom/Reserved)", base.DEC, nil, 0x00000100)
local f_type    = ProtoField.uint8 ("spn_ioam.fih.type",  "Type (Extension Data Type)", base.HEX)
local f_ext     = ProtoField.bytes ("spn_ioam.ext",       "IOAM Extension Data")

spn_ioam.fields = {
    f_fii, f_fii_label, f_fii_tc, f_fii_s, f_fii_ttl,
    f_fih, f_flowid, f_lflag, f_dflag, f_rbit, f_srbit, f_type, f_ext,
    f_mpls_raw, f_mpls_lab, f_mpls_tc, f_mpls_s, f_mpls_ttl,
}

local TYPE_DESC = {
    [0x00] = "Reserved",
    [0x01] = "Basic detection info, no extension header",
    [0x02] = "Optional per-hop detection info, no extension header",
}

-- ---------------------------------------------------------------- helpers
-- Returns the absolute offset consumed by the sub-dissector.
local function call_sub(tvb, pinfo, tree, off, name)
    local d = Dissector.get(name)
    if d == nil then
        return 0
    end
    local sub = tvb(off, tvb:len() - off):tvb()
    local n = d:call(sub, pinfo, tree)
    if type(n) ~= "number" or n <= 0 then
        n = tvb:len() - off
    end
    return off + n
end

-- Dispatch payload by IP version; items are added to parent (sibling of MPLS/IOAM).
local function dissect_payload(tvb, pinfo, parent, off)
    if tvb:len() - off <= 0 then
        return tvb:len()
    end
    local ver = math.floor(tvb(off, 1):uint() / 16)
    local name = "data"
    if ver == 4 then
        name = "ip"
    elseif ver == 6 then
        name = "ipv6"
    end
    local n = call_sub(tvb, pinfo, parent, off, name)
    if n <= off then
        n = call_sub(tvb, pinfo, parent, off, "data")
    end
    return n
end

local function label_fields(item, tvb, pos)
    item:add(f_mpls_lab, tvb(pos, 4))
    item:add(f_mpls_tc,  tvb(pos, 4))
    item:add(f_mpls_s,   tvb(pos, 4))
    item:add(f_mpls_ttl, tvb(pos, 4))
end

-- ---------------------------------------------------------------- FIH
-- parent is the sibling level for the payload; root is the spn_ioam item.
local function dissect_fih(tvb, pinfo, off, root, parent)
    local rem = tvb:len() - off
    if rem < 4 then
        if rem > 0 then
            root:add(f_ext, tvb(off, rem))
        end
        return tvb:len()
    end

    local fih    = tvb(off, 4):uint()
    local flowid = math.floor(fih / 4096)
    local lflag  = math.floor(fih / 2048) % 2
    local dflag  = math.floor(fih / 1024) % 2
    local typ    = fih % 256

    local tdesc = TYPE_DESC[typ] or string.format("Reserved for extension (0x%02X)", typ)

    local fi = root:add(f_fih, tvb(off, 4))
    fi:set_text(string.format("Flow Instruction Header (FIH): 0x%08X, Flow ID=%d, L=%d, D=%d, Type=0x%02X",
                              fih, flowid, lflag, dflag, typ))
    fi:add(f_flowid, tvb(off, 4))
    fi:add(f_lflag,  tvb(off, 4))
    fi:add(f_dflag,  tvb(off, 4))
    fi:add(f_rbit,   tvb(off, 4))
    fi:add(f_srbit,  tvb(off, 4))
    local ti = fi:add(f_type, tvb(off + 3, 1))
    ti:append_text("  " .. tdesc)

    root:append_text(string.format(": Flow ID=%d, L=%d, D=%d, Type=0x%02X",
                                   flowid, lflag, dflag, typ))

    if typ == 1 or typ == 2 then
        dissect_payload(tvb, pinfo, parent or root, off + 4)
    elseif rem > 4 then
        root:add(f_ext, tvb(off + 4, rem - 4))
    end

    -- set columns last, otherwise the payload dissector overwrites them
    pinfo.cols.protocol = "SPN-IOAM"
    pinfo.cols.info = string.format("[IOAM FlowID=%d L=%d D=%d] %s",
                                    flowid, lflag, dflag, tostring(pinfo.cols.info))
    return tvb:len()
end

-- ---------------------------------------------------------------- entry 1
-- Called from the "mpls.label" dissector table; tvb starts at the FIH.
function spn_ioam.dissector(tvb, pinfo, tree)
    if tvb:len() < 4 then
        return 0
    end
    local root = tree:add(spn_ioam, tvb(0, math.min(4, tvb:len())))
    dissect_fih(tvb, pinfo, 0, root, tree)
    return tvb:len()
end

-- ---------------------------------------------------------------- entry 2
-- ethertype 0x8847 handler: walks the label stack when override is enabled.
function spn_stack.dissector(tvb, pinfo, tree)
    local want     = tonumber(spn_ioam.prefs.guidance_label) or 12
    local override = spn_ioam.prefs.ethertype_override
    local len      = tvb:len()

    local pos = 0
    local hit = nil
    while pos + 4 <= len do
        local v = tvb(pos, 4):uint()
        if math.floor(v / 4096) == want then
            hit = { pos = pos }
            break
        end
        if math.floor(v / 256) % 2 == 1 then     -- bottom of stack, not the guidance label
            break
        end
        pos = pos + 4
    end

    if hit == nil or not override then
        local n = call_sub(tvb, pinfo, tree, 0, "mpls")
        if n <= 0 then
            n = call_sub(tvb, pinfo, tree, 0, "data")
        end
        return n
    end

    local p = 0
    while p < hit.pos do
        local v  = tvb(p, 4):uint()
        local li = tree:add(f_mpls_raw, tvb(p, 4))
        li:set_text(string.format("MPLS Label: %d  (TC=%d, S=%d, TTL=%d)",
                                  math.floor(v / 4096), math.floor(v / 512) % 8,
                                  math.floor(v / 256) % 2, v % 256))
        label_fields(li, tvb, p)
        p = p + 4
    end

    local v   = tvb(hit.pos, 4):uint()
    local fii = tree:add(f_fii, tvb(hit.pos, 4))
    fii:set_text(string.format("IOAM Guidance Label FII: Label=%d  (TC=%d, S=%d, TTL=%d)",
                               math.floor(v / 4096), math.floor(v / 512) % 8,
                               math.floor(v / 256) % 2, v % 256))
    fii:add(f_fii_label, tvb(hit.pos, 4))
    fii:add(f_fii_tc,    tvb(hit.pos, 4))
    fii:add(f_fii_s,     tvb(hit.pos, 4))
    fii:add(f_fii_ttl,   tvb(hit.pos, 4))

    local fih_off = hit.pos + 4
    if fih_off < len then
        local root = tree:add(spn_ioam, tvb(fih_off, math.min(4, len - fih_off)))
        dissect_fih(tvb, pinfo, fih_off, root, tree)
    end
    return len
end

-- ---------------------------------------------------------------- registration
local function table_get(tname)
    local ok, tbl = pcall(function() return DissectorTable.get(tname) end)
    if ok and tbl ~= nil then
        return tbl
    end
    ok, tbl = pcall(function() return DissectorTable.lookup(tname) end)
    if ok and tbl ~= nil then
        return tbl
    end
    return nil
end

local function table_add(tname, value, dissector)
    local tbl = table_get(tname)
    if tbl == nil then
        return false
    end
    local ok = pcall(function() tbl:add(value, dissector) end)
    return ok
end

local has_label_table = table_add("mpls.label", tonumber(spn_ioam.prefs.guidance_label) or 12, spn_ioam)

if spn_ioam.prefs.ethertype_override or (not has_label_table) then
    table_add("ethertype", 0x8847, spn_stack)
end
