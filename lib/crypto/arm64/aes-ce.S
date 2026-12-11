/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * AES cipher for ARMv8 with Crypto Extensions
 *
 * Copyright (C) 2013 - 2017 Linaro Ltd <ard.biesheuvel@linaro.org>
 */

#include <linux/linkage.h>
#include <asm/assembler.h>

#define AES_FUNC_START(func)		SYM_FUNC_START(ce_ ## func)
#define AES_FUNC_END(func)		SYM_FUNC_END(ce_ ## func)

	.arch		armv8-a+crypto

	xtsmask		.req	v16
	cbciv		.req	v16
	vctr		.req	v16

	.macro		xts_reload_mask, tmp
	.endm

	.macro		xts_cts_skip_tw, reg, lbl
	.endm

	/* preload all round keys */
	.macro		load_round_keys, rk, nr, tmp
	add		\tmp, \rk, \nr, sxtw #4
	sub		\tmp, \tmp, #160
	ld1		{v17.4s-v20.4s}, [\rk]
	ld1		{v21.4s-v24.4s}, [\tmp], #64
	ld1		{v25.4s-v28.4s}, [\tmp], #64
	ld1		{v29.4s-v31.4s}, [\tmp]
	.endm

	/* prepare for encryption with key in rk[] */
	.macro		enc_prepare, rounds, rk, temp
	load_round_keys	\rk, \rounds, \temp
	.endm

	/* prepare for encryption (again) but with new key in rk[] */
	.macro		enc_switch_key, rounds, rk, temp
	load_round_keys	\rk, \rounds, \temp
	.endm

	/* prepare for decryption with key in rk[] */
	.macro		dec_prepare, rounds, rk, temp
	load_round_keys	\rk, \rounds, \temp
	.endm

	.macro		do_enc_Nx, de, mc, k, i0, i1, i2, i3, i4
	aes\de		\i0\().16b, \k\().16b
	aes\mc		\i0\().16b, \i0\().16b
	.ifnb		\i1
	aes\de		\i1\().16b, \k\().16b
	aes\mc		\i1\().16b, \i1\().16b
	.ifnb		\i3
	aes\de		\i2\().16b, \k\().16b
	aes\mc		\i2\().16b, \i2\().16b
	aes\de		\i3\().16b, \k\().16b
	aes\mc		\i3\().16b, \i3\().16b
	.ifnb		\i4
	aes\de		\i4\().16b, \k\().16b
	aes\mc		\i4\().16b, \i4\().16b
	.endif
	.endif
	.endif
	.endm

	/* up to 5 interleaved encryption rounds with the same round key */
	.macro		round_Nx, enc, k, i0, i1, i2, i3, i4
	.ifc		\enc, e
	do_enc_Nx	e, mc, \k, \i0, \i1, \i2, \i3, \i4
	.else
	do_enc_Nx	d, imc, \k, \i0, \i1, \i2, \i3, \i4
	.endif
	.endm

	/* up to 5 interleaved final rounds */
	.macro		fin_round_Nx, de, k, k2, i0, i1, i2, i3, i4
	aes\de		\i0\().16b, \k\().16b
	.ifnb		\i1
	aes\de		\i1\().16b, \k\().16b
	.ifnb		\i3
	aes\de		\i2\().16b, \k\().16b
	aes\de		\i3\().16b, \k\().16b
	.ifnb		\i4
	aes\de		\i4\().16b, \k\().16b
	.endif
	.endif
	.endif
	eor		\i0\().16b, \i0\().16b, \k2\().16b
	.ifnb		\i1
	eor		\i1\().16b, \i1\().16b, \k2\().16b
	.ifnb		\i3
	eor		\i2\().16b, \i2\().16b, \k2\().16b
	eor		\i3\().16b, \i3\().16b, \k2\().16b
	.ifnb		\i4
	eor		\i4\().16b, \i4\().16b, \k2\().16b
	.endif
	.endif
	.endif
	.endm

	/* up to 5 interleaved blocks */
	.macro		do_block_Nx, enc, rounds, i0, i1, i2, i3, i4
	tbz		\rounds, #2, .L\@	/* 128 bits */
	round_Nx	\enc, v17, \i0, \i1, \i2, \i3, \i4
	round_Nx	\enc, v18, \i0, \i1, \i2, \i3, \i4
	tbz		\rounds, #1, .L\@	/* 192 bits */
	round_Nx	\enc, v19, \i0, \i1, \i2, \i3, \i4
	round_Nx	\enc, v20, \i0, \i1, \i2, \i3, \i4
.L\@:	.irp		key, v21, v22, v23, v24, v25, v26, v27, v28, v29
	round_Nx	\enc, \key, \i0, \i1, \i2, \i3, \i4
	.endr
	fin_round_Nx	\enc, v30, v31, \i0, \i1, \i2, \i3, \i4
	.endm

	.macro		encrypt_block, in, rounds, t0, t1, t2
	do_block_Nx	e, \rounds, \in
	.endm

	.macro		encrypt_block4x, i0, i1, i2, i3, rounds, t0, t1, t2
	do_block_Nx	e, \rounds, \i0, \i1, \i2, \i3
	.endm

	.macro		encrypt_block5x, i0, i1, i2, i3, i4, rounds, t0, t1, t2
	do_block_Nx	e, \rounds, \i0, \i1, \i2, \i3, \i4
	.endm

	.macro		decrypt_block, in, rounds, t0, t1, t2
	do_block_Nx	d, \rounds, \in
	.endm

	.macro		decrypt_block4x, i0, i1, i2, i3, rounds, t0, t1, t2
	do_block_Nx	d, \rounds, \i0, \i1, \i2, \i3
	.endm

	.macro		decrypt_block5x, i0, i1, i2, i3, i4, rounds, t0, t1, t2
	do_block_Nx	d, \rounds, \i0, \i1, \i2, \i3, \i4
	.endm

#define MAX_STRIDE	5

#include "aes-modes.S"

	/*
	 * 8-way interleaved AES rounds across v0..v7 with preloaded round keys
	 * v17..v31, saturating wide Apple Silicon CE AES pipelines.
	 */
	.macro		round_8x, de, mc, k
	aes\de		v0.16b, \k\().16b
	aes\mc		v0.16b, v0.16b
	aes\de		v1.16b, \k\().16b
	aes\mc		v1.16b, v1.16b
	aes\de		v2.16b, \k\().16b
	aes\mc		v2.16b, v2.16b
	aes\de		v3.16b, \k\().16b
	aes\mc		v3.16b, v3.16b
	aes\de		v4.16b, \k\().16b
	aes\mc		v4.16b, v4.16b
	aes\de		v5.16b, \k\().16b
	aes\mc		v5.16b, v5.16b
	aes\de		v6.16b, \k\().16b
	aes\mc		v6.16b, v6.16b
	aes\de		v7.16b, \k\().16b
	aes\mc		v7.16b, v7.16b
	.endm

	.macro		fin_round_8x, de, k, k2
	aes\de		v0.16b, \k\().16b
	aes\de		v1.16b, \k\().16b
	aes\de		v2.16b, \k\().16b
	aes\de		v3.16b, \k\().16b
	aes\de		v4.16b, \k\().16b
	aes\de		v5.16b, \k\().16b
	aes\de		v6.16b, \k\().16b
	aes\de		v7.16b, \k\().16b
	eor		v0.16b, v0.16b, \k2\().16b
	eor		v1.16b, v1.16b, \k2\().16b
	eor		v2.16b, v2.16b, \k2\().16b
	eor		v3.16b, v3.16b, \k2\().16b
	eor		v4.16b, v4.16b, \k2\().16b
	eor		v5.16b, v5.16b, \k2\().16b
	eor		v6.16b, v6.16b, \k2\().16b
	eor		v7.16b, v7.16b, \k2\().16b
	.endm

	.macro		do_block_8x, enc, rounds
	.ifc		\enc, e
	tbz		\rounds, #2, .L8x\@
	round_8x	e, mc, v17
	round_8x	e, mc, v18
	tbz		\rounds, #1, .L8x\@
	round_8x	e, mc, v19
	round_8x	e, mc, v20
.L8x\@:	.irp		key, v21, v22, v23, v24, v25, v26, v27, v28, v29
	round_8x	e, mc, \key
	.endr
	fin_round_8x	e, v30, v31
	.else
	tbz		\rounds, #2, .L8x\@
	round_8x	d, imc, v17
	round_8x	d, imc, v18
	tbz		\rounds, #1, .L8x\@
	round_8x	d, imc, v19
	round_8x	d, imc, v20
.L8x\@:	.irp		key, v21, v22, v23, v24, v25, v26, v27, v28, v29
	round_8x	d, imc, \key
	.endr
	fin_round_8x	d, v30, v31
	.endif
	.endm

SYM_FUNC_START_LOCAL(aes_encrypt_block8x)
	do_block_8x	e, w3
	ret
SYM_FUNC_END(aes_encrypt_block8x)

SYM_FUNC_START_LOCAL(aes_decrypt_block8x)
	do_block_8x	d, w3
	ret
SYM_FUNC_END(aes_decrypt_block8x)

	/*
	 * ce_aes_xts_encrypt_pretw(u8 out[], u8 const in[], u32 const rk1[],
	 *			    int rounds, int sector_bytes,
	 *			    u8 const tweaks[], int n_sectors)
	 * ce_aes_xts_decrypt_pretw(u8 out[], u8 const in[], u32 const rk1[],
	 *			    int rounds, int sector_bytes,
	 *			    u8 const tweaks[], int n_sectors)
	 *
	 * Preconditions: sector_bytes > 0 && (sector_bytes & 127) == 0,
	 * n_sectors > 0, and tweaks[0..n_sectors-1] hold pre-encrypted
	 * 16-byte initial tweaks. Loads rk1 once across all n_sectors and
	 * processes 8 blocks (128 bytes) per iteration.
	 */
SYM_FUNC_START(ce_aes_xts_encrypt_pretw)
	frame_push	0
	stp		d8, d9, [sp, #-64]!
	stp		d10, d11, [sp, #16]
	stp		d12, d13, [sp, #32]
	stp		d14, d15, [sp, #48]
	xts_load_mask	v0
	enc_prepare	w3, x2, x8
.Lxts_enc_pretw_sector:
	ld1		{v8.16b}, [x5], #16
	mov		w9, w4
	b		.Lxts_enc_pretw_8x
.Lxts_enc_pretw_next:
	next_tweak	v8, v8, v0
.Lxts_enc_pretw_8x:
	next_tweak	v9,  v8,  v0
	next_tweak	v10, v9,  v0
	next_tweak	v11, v10, v0
	next_tweak	v12, v11, v0
	next_tweak	v13, v12, v0
	next_tweak	v14, v13, v0
	next_tweak	v15, v14, v0
	prfm		pldl1strm, [x1, #256]
	ld1		{v0.16b-v3.16b}, [x1], #64
	ld1		{v4.16b-v7.16b}, [x1], #64
	eor		v0.16b, v0.16b, v8.16b
	eor		v1.16b, v1.16b, v9.16b
	eor		v2.16b, v2.16b, v10.16b
	eor		v3.16b, v3.16b, v11.16b
	eor		v4.16b, v4.16b, v12.16b
	eor		v5.16b, v5.16b, v13.16b
	eor		v6.16b, v6.16b, v14.16b
	eor		v7.16b, v7.16b, v15.16b
	bl		aes_encrypt_block8x
	eor		v0.16b, v0.16b, v8.16b
	eor		v1.16b, v1.16b, v9.16b
	eor		v2.16b, v2.16b, v10.16b
	eor		v3.16b, v3.16b, v11.16b
	eor		v4.16b, v4.16b, v12.16b
	eor		v5.16b, v5.16b, v13.16b
	eor		v6.16b, v6.16b, v14.16b
	eor		v7.16b, v7.16b, v15.16b
	st1		{v0.16b-v3.16b}, [x0], #64
	st1		{v4.16b-v7.16b}, [x0], #64
	mov		v8.16b, v15.16b
	subs		w9, w9, #128
	bgt		.Lxts_enc_pretw_next
	subs		w6, w6, #1
	bgt		.Lxts_enc_pretw_sector
	ldp		d14, d15, [sp, #48]
	ldp		d12, d13, [sp, #32]
	ldp		d10, d11, [sp, #16]
	ldp		d8, d9, [sp], #64
	frame_pop
	ret
SYM_FUNC_END(ce_aes_xts_encrypt_pretw)

SYM_FUNC_START(ce_aes_xts_decrypt_pretw)
	frame_push	0
	stp		d8, d9, [sp, #-64]!
	stp		d10, d11, [sp, #16]
	stp		d12, d13, [sp, #32]
	stp		d14, d15, [sp, #48]
	xts_load_mask	v0
	dec_prepare	w3, x2, x8
.Lxts_dec_pretw_sector:
	ld1		{v8.16b}, [x5], #16
	mov		w9, w4
	b		.Lxts_dec_pretw_8x
.Lxts_dec_pretw_next:
	next_tweak	v8, v8, v0
.Lxts_dec_pretw_8x:
	next_tweak	v9,  v8,  v0
	next_tweak	v10, v9,  v0
	next_tweak	v11, v10, v0
	next_tweak	v12, v11, v0
	next_tweak	v13, v12, v0
	next_tweak	v14, v13, v0
	next_tweak	v15, v14, v0
	prfm		pldl1strm, [x1, #256]
	ld1		{v0.16b-v3.16b}, [x1], #64
	ld1		{v4.16b-v7.16b}, [x1], #64
	eor		v0.16b, v0.16b, v8.16b
	eor		v1.16b, v1.16b, v9.16b
	eor		v2.16b, v2.16b, v10.16b
	eor		v3.16b, v3.16b, v11.16b
	eor		v4.16b, v4.16b, v12.16b
	eor		v5.16b, v5.16b, v13.16b
	eor		v6.16b, v6.16b, v14.16b
	eor		v7.16b, v7.16b, v15.16b
	bl		aes_decrypt_block8x
	eor		v0.16b, v0.16b, v8.16b
	eor		v1.16b, v1.16b, v9.16b
	eor		v2.16b, v2.16b, v10.16b
	eor		v3.16b, v3.16b, v11.16b
	eor		v4.16b, v4.16b, v12.16b
	eor		v5.16b, v5.16b, v13.16b
	eor		v6.16b, v6.16b, v14.16b
	eor		v7.16b, v7.16b, v15.16b
	st1		{v0.16b-v3.16b}, [x0], #64
	st1		{v4.16b-v7.16b}, [x0], #64
	mov		v8.16b, v15.16b
	subs		w9, w9, #128
	bgt		.Lxts_dec_pretw_next
	subs		w6, w6, #1
	bgt		.Lxts_dec_pretw_sector
	ldp		d14, d15, [sp, #48]
	ldp		d12, d13, [sp, #32]
	ldp		d10, d11, [sp, #16]
	ldp		d8, d9, [sp], #64
	frame_pop
	ret
SYM_FUNC_END(ce_aes_xts_decrypt_pretw)
