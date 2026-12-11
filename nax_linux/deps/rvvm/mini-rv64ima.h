#ifndef _MINI_RV64IMAH_H
#define _MINI_RV64IMAH_H

/**
 * mini-rv64ima.h -- RV64IMA single-header interpreter.
 *
 * Derived from cnlohr's mini-rv32ima.h (MIT).
 * Migrated to RV64IMA for NaxDarks by DarksBlack.
 *
 * Changes from RV32IMA:
 *   - 64-bit registers, PC, and XLEN-wide CSRs
 *   - LD / SD / LWU load/store instructions
 *   - OP-IMM-32 (0x1B) and OP-32 (0x3B) W-suffix instructions
 *   - 6-bit shift amounts for base shifts
 *   - 128-bit multiply for MULH/MULHSU/MULHU
 *   - 64-bit DIV/REM
 *   - LW now sign-extends to 64 bits
 *   - A extension: LR.W / SC.W / AMO*.W preserved; LR.D / SC.D / AMO*.D added
 */

#ifndef MINIRV64WARN
	#define MINIRV64WARN( x... );
#endif

#ifndef MINIRV64_DECORATE
	#define MINIRV64_DECORATE static
#endif

#ifndef MINIRV64_RAM_IMAGE_OFFSET
	#define MINIRV64_RAM_IMAGE_OFFSET  0x40000000ULL
#endif

#ifndef MINIRV64_MMIO_RANGE
	#define MINIRV64_MMIO_RANGE(n)  (0x10000000ULL <= (n) && (n) < 0x12000000ULL)
#endif

#ifndef MINIRV64_POSTEXEC
	#define MINIRV64_POSTEXEC(...);
#endif

#ifndef MINIRV64_HANDLE_MEM_STORE_CONTROL
	#define MINIRV64_HANDLE_MEM_STORE_CONTROL(...);
#endif

#ifndef MINIRV64_HANDLE_MEM_LOAD_CONTROL
	#define MINIRV64_HANDLE_MEM_LOAD_CONTROL(...);
#endif

#ifndef MINIRV64_OTHERCSR_WRITE
	#define MINIRV64_OTHERCSR_WRITE(...);
#endif

#ifndef MINIRV64_OTHERCSR_READ
	#define MINIRV64_OTHERCSR_READ(...);
#endif

#ifndef MINIRV64_CUSTOM_MEMORY_BUS
	#define MINIRV64_STORE4( ofs, val ) *(uint32_t*)(image + ofs) = val
	#define MINIRV64_STORE2( ofs, val ) *(uint16_t*)(image + ofs) = val
	#define MINIRV64_STORE1( ofs, val ) *(uint8_t*)(image + ofs) = val
	#define MINIRV64_STORE8( ofs, val ) *(uint64_t*)(image + ofs) = val
	#define MINIRV64_LOAD4( ofs ) *(uint32_t*)(image + ofs)
	#define MINIRV64_LOAD2( ofs ) *(uint16_t*)(image + ofs)
	#define MINIRV64_LOAD1( ofs ) *(uint8_t*)(image + ofs)
	#define MINIRV64_LOAD8( ofs ) *(uint64_t*)(image + ofs)
	#define MINIRV64_LOAD2_SIGNED( ofs ) *(int16_t*)(image + ofs)
	#define MINIRV64_LOAD1_SIGNED( ofs ) *(int8_t*)(image + ofs)
	#define MINIRV64_LOAD4_SIGNED( ofs ) *(int32_t*)(image + ofs)
#endif

struct MiniRV64IMAState
{
	uint64_t regs[32];

	uint64_t pc;
	uint64_t mstatus;
	uint64_t mscratch;
	uint64_t mtvec;
	uint64_t mepc;
	uint64_t mtval;
	uint64_t mcause;
	uint64_t mie;
	uint64_t mip;

	uint32_t cyclel;
	uint32_t cycleh;

	uint32_t timerl;
	uint32_t timerh;
	uint32_t timermatchl;
	uint32_t timermatchh;

	// Bits 0..1 = privilege.
	// Bit 2 = WFI (Wait for interrupt)
	// Bit 3+ = Load/Store reservation LSBs.
	uint32_t extraflags;
};

#ifndef MINIRV64_STEPPROTO
MINIRV64_DECORATE int32_t MiniRV64IMAStep( struct MiniRV64IMAState * state, uint8_t * image, uint64_t vProcAddress, uint32_t elapsedUs, int count );
#endif

/* sign-extend a 32-bit value to 64 bits */
static inline uint64_t rv64_sext32(uint32_t v) { return (uint64_t)(int64_t)(int32_t)v; }

#ifdef MINIRV64_IMPLEMENTATION

#ifndef MINIRV64_CUSTOM_INTERNALS
#define CSR( x ) state->x
#define SETCSR( x, val ) { state->x = val; }
#define REG( x ) state->regs[x]
#define REGSET( x, val ) { state->regs[x] = val; }
#endif

#ifndef MINIRV64_STEPPROTO
MINIRV64_DECORATE int32_t MiniRV64IMAStep( struct MiniRV64IMAState * state, uint8_t * image, uint64_t vProcAddress, uint32_t elapsedUs, int count )
#else
MINIRV64_STEPPROTO
#endif
{
	uint32_t new_timer = CSR( timerl ) + elapsedUs;
	if( new_timer < CSR( timerl ) ) CSR( timerh )++;
	CSR( timerl ) = new_timer;

	// Handle Timer interrupt.
	if( ( CSR( timerh ) > CSR( timermatchh ) || ( CSR( timerh ) == CSR( timermatchh ) && CSR( timerl ) > CSR( timermatchl ) ) ) && ( CSR( timermatchh ) || CSR( timermatchl ) ) )
	{
		CSR( extraflags ) &= ~4; // Clear WFI
		CSR( mip ) |= 1<<7; //MTIP of MIP
	}
	else
		CSR( mip ) &= ~(1<<7);

	// If WFI, don't run processor.
	if( CSR( extraflags ) & 4 )
		return 1;

	uint64_t trap = 0;
	uint64_t rval = 0;
	uint64_t pc = CSR( pc );
	uint32_t cycle = CSR( cyclel );

	if( ( CSR( mip ) & (1<<7) ) && ( CSR( mie ) & (1<<7) ) && ( CSR( mstatus ) & 0x8 ) )
	{
		// Timer interrupt.
		trap = 0x8000000000000007ULL;
		pc -= 4;
	}
	else // No timer interrupt?  Execute a bunch of instructions.
	for( int icount = 0; icount < count; icount++ )
	{
		uint32_t ir = 0;
		rval = 0;
		cycle++;
		uint64_t ofs_pc = pc - MINIRV64_RAM_IMAGE_OFFSET;

		if( ofs_pc >= MINI_RV64_RAM_SIZE )
		{
			trap = 1 + 1;  // Instruction access fault.
			break;
		}
		else if( ofs_pc & 3 )
		{
			trap = 1 + 0;  // Instruction address misaligned.
			break;
		}
		else
		{
			ir = MINIRV64_LOAD4( (uint32_t)ofs_pc );
			uint32_t rdid = (ir >> 7) & 0x1f;

			switch( ir & 0x7f )
			{
				case 0x37: // LUI (0b0110111)
					rval = rv64_sext32( ir & 0xfffff000 );
					break;
				case 0x17: // AUIPC (0b0010111)
					rval = pc + (int64_t)(int32_t)( ir & 0xfffff000 );
					break;
				case 0x6F: // JAL (0b1101111)
				{
					int32_t reladdy = ((ir & 0x80000000)>>11) | ((ir & 0x7fe00000)>>20) | ((ir & 0x00100000)>>9) | ((ir&0x000ff000));
					if( reladdy & 0x00100000 ) reladdy |= 0xffe00000; // Sign extension.
					rval = pc + 4;
					pc = pc + (int64_t)reladdy - 4;
					break;
				}
				case 0x67: // JALR (0b1100111)
				{
					uint32_t imm = ir >> 20;
					int64_t imm_se = (int64_t)(int32_t)(imm | (( imm & 0x800 )?0xfffff000:0));
					rval = pc + 4;
					pc = ( (REG( (ir >> 15) & 0x1f ) + imm_se) & ~(uint64_t)1) - 4;
					break;
				}
				case 0x63: // Branch (0b1100011)
				{
					uint32_t immm4 = ((ir & 0xf00)>>7) | ((ir & 0x7e000000)>>20) | ((ir & 0x80) << 4) | ((ir >> 31)<<12);
					if( immm4 & 0x1000 ) immm4 |= 0xffffe000;
					int64_t rs1 = (int64_t)REG((ir >> 15) & 0x1f);
					int64_t rs2 = (int64_t)REG((ir >> 20) & 0x1f);
					uint64_t branch_target = pc + (int64_t)(int32_t)immm4 - 4;
					rdid = 0;
					switch( ( ir >> 12 ) & 0x7 )
					{
						case 0: if( rs1 == rs2 ) pc = branch_target; break;                               // BEQ
						case 1: if( rs1 != rs2 ) pc = branch_target; break;                               // BNE
						case 4: if( rs1 < rs2 ) pc = branch_target; break;                                // BLT
						case 5: if( rs1 >= rs2 ) pc = branch_target; break;                               // BGE
						case 6: if( (uint64_t)rs1 < (uint64_t)rs2 ) pc = branch_target; break;            // BLTU
						case 7: if( (uint64_t)rs1 >= (uint64_t)rs2 ) pc = branch_target; break;           // BGEU
						default: trap = (2+1);
					}
					break;
				}
				case 0x03: // Load (0b0000011)
				{
					uint64_t rs1 = REG((ir >> 15) & 0x1f);
					uint32_t imm = ir >> 20;
					int64_t imm_se = (int64_t)(int32_t)(imm | (( imm & 0x800 )?0xfffff000:0));
					uint64_t addr = rs1 + imm_se;

					if( addr < MINIRV64_RAM_IMAGE_OFFSET || addr - MINIRV64_RAM_IMAGE_OFFSET >= MINI_RV64_RAM_SIZE - 7 )
					{
						if( MINIRV64_MMIO_RANGE( addr ) )
						{
							uint64_t mmio_rval = 0;
							MINIRV64_HANDLE_MEM_LOAD_CONTROL( addr, mmio_rval );
							rval = mmio_rval;
						}
						else
						{
							trap = (5+1);
							rval = addr;
						}
					}
					else
					{
						uint32_t rsval = (uint32_t)(addr - MINIRV64_RAM_IMAGE_OFFSET);
						switch( ( ir >> 12 ) & 0x7 )
						{
							case 0: rval = (uint64_t)(int64_t)(int8_t)MINIRV64_LOAD1( rsval ); break;    // LB
							case 1: rval = (uint64_t)(int64_t)(int16_t)MINIRV64_LOAD2( rsval ); break;    // LH
							case 2: rval = (uint64_t)(int64_t)(int32_t)MINIRV64_LOAD4( rsval ); break;    // LW (sign-extends in RV64!)
							case 3: rval = MINIRV64_LOAD8( rsval ); break;                                // LD
							case 4: rval = (uint64_t)MINIRV64_LOAD1( rsval ); break;                      // LBU
							case 5: rval = (uint64_t)MINIRV64_LOAD2( rsval ); break;                      // LHU
							case 6: rval = (uint64_t)MINIRV64_LOAD4( rsval ); break;                      // LWU
							default: trap = (2+1);
						}
					}
					break;
				}
				case 0x23: // Store (0b0100011)
				{
					uint64_t rs1 = REG((ir >> 15) & 0x1f);
					uint64_t rs2 = REG((ir >> 20) & 0x1f);
					uint32_t addy_imm = ( ( ir >> 7 ) & 0x1f ) | ( ( ir & 0xfe000000 ) >> 20 );
					if( addy_imm & 0x800 ) addy_imm |= 0xfffff000;
					uint64_t addr = rs1 + (int64_t)(int32_t)addy_imm;
					rdid = 0;

					if( addr < MINIRV64_RAM_IMAGE_OFFSET || addr - MINIRV64_RAM_IMAGE_OFFSET >= MINI_RV64_RAM_SIZE - 7 )
					{
						if( MINIRV64_MMIO_RANGE( addr ) )
						{
							MINIRV64_HANDLE_MEM_STORE_CONTROL( addr, rs2 );
						}
						else
						{
							trap = (7+1); // Store access fault.
							rval = addr;
						}
					}
					else
					{
						uint32_t off = (uint32_t)(addr - MINIRV64_RAM_IMAGE_OFFSET);
						switch( ( ir >> 12 ) & 0x7 )
						{
							case 0: MINIRV64_STORE1( off, (uint8_t)rs2 ); break;      // SB
							case 1: MINIRV64_STORE2( off, (uint16_t)rs2 ); break;     // SH
							case 2: MINIRV64_STORE4( off, (uint32_t)rs2 ); break;     // SW
							case 3: MINIRV64_STORE8( off, rs2 ); break;               // SD
							default: trap = (2+1);
						}
					}
					break;
				}
				case 0x13: // OP-IMM (0b0010011) — 64-bit immediate operations
				case 0x33: // OP     (0b0110011) — 64-bit register operations
				{
					uint32_t imm = ir >> 20;
					int64_t imm_se = (int64_t)(int32_t)(imm | (( imm & 0x800 )?0xfffff000:0));
					uint64_t rs1 = REG((ir >> 15) & 0x1f);
					uint32_t is_reg = !!( ir & 0x20 );
					uint64_t rs2 = is_reg ? REG(imm & 0x1f) : (uint64_t)imm_se;

					if( is_reg && ( ir & 0x02000000 ) )
					{
						switch( (ir>>12)&7 ) // RV64M
						{
							case 0: rval = rs1 * rs2; break; // MUL
#ifndef CUSTOM_MULH
							case 1: { __int128 r = (__int128)(int64_t)rs1 * (__int128)(int64_t)rs2; rval = (uint64_t)(r >> 64); break; } // MULH
							case 2: { __int128 r = (__int128)(int64_t)rs1 * (unsigned __int128)rs2; rval = (uint64_t)(r >> 64); break; } // MULHSU
							case 3: { unsigned __int128 r = (unsigned __int128)rs1 * (unsigned __int128)rs2; rval = (uint64_t)(r >> 64); break; } // MULHU
#else
							CUSTOM_MULH
#endif
							case 4: if( rs2 == 0 ) rval = (uint64_t)-1LL; else rval = ((int64_t)rs1 == INT64_MIN && (int64_t)rs2 == -1) ? rs1 : (uint64_t)((int64_t)rs1 / (int64_t)rs2); break; // DIV
							case 5: if( rs2 == 0 ) rval = UINT64_MAX; else rval = rs1 / rs2; break; // DIVU
							case 6: if( rs2 == 0 ) rval = rs1; else rval = ((int64_t)rs1 == INT64_MIN && (int64_t)rs2 == -1) ? 0 : (uint64_t)((int64_t)rs1 % (int64_t)rs2); break; // REM
							case 7: if( rs2 == 0 ) rval = rs1; else rval = rs1 % rs2; break; // REMU
						}
					}
					else
					{
						switch( (ir>>12)&7 )
						{
							case 0: rval = (is_reg && (ir & 0x40000000) ) ? ( rs1 - rs2 ) : ( rs1 + rs2 ); break; // ADD / SUB / ADDI
							case 1: rval = rs1 << (rs2 & 0x3F); break;                                             // SLL / SLLI (6-bit shamt)
							case 2: rval = (int64_t)rs1 < (int64_t)rs2; break;                                      // SLT / SLTI
							case 3: rval = rs1 < rs2; break;                                                        // SLTU / SLTIU
							case 4: rval = rs1 ^ rs2; break;                                                        // XOR / XORI
							case 5: rval = (ir & 0x40000000 ) ? ( (uint64_t)((int64_t)rs1 >> (rs2 & 0x3F)) ) : ( rs1 >> (rs2 & 0x3F) ); break; // SRA / SRL / SRAI / SRLI
							case 6: rval = rs1 | rs2; break;                                                        // OR / ORI
							case 7: rval = rs1 & rs2; break;                                                        // AND / ANDI
						}
					}
					break;
				}
				case 0x1B: // OP-IMM-32 (0b0011011) — W-suffix immediate operations
				{
					uint32_t imm = ir >> 20;
					int32_t imm_se = (int32_t)(imm | (( imm & 0x800 )?0xfffff000:0));
					uint32_t rs1_lo = (uint32_t)REG((ir >> 15) & 0x1f);
					uint32_t result32;

					switch( (ir>>12)&7 )
					{
						case 0: result32 = rs1_lo + (uint32_t)imm_se; break;                                        // ADDIW
						case 1: result32 = rs1_lo << (imm & 0x1F); break;                                           // SLLIW
						case 5: result32 = (ir & 0x40000000) ? (uint32_t)((int32_t)rs1_lo >> (imm & 0x1F)) : (rs1_lo >> (imm & 0x1F)); break; // SRAIW / SRLIW
						default: trap = (2+1); result32 = 0;
					}
					if( !trap ) rval = rv64_sext32( result32 );
					break;
				}
				case 0x3B: // OP-32 (0b0111011) — W-suffix register operations
				{
					uint32_t rs1_lo = (uint32_t)REG((ir >> 15) & 0x1f);
					uint32_t rs2_lo = (uint32_t)REG((ir >> 20) & 0x1f);
					uint32_t result32;

					if( ir & 0x02000000 ) // RV64M W-suffix
					{
						switch( (ir>>12)&7 )
						{
							case 0: result32 = rs1_lo * rs2_lo; break; // MULW
							case 4: if( rs2_lo == 0 ) result32 = (uint32_t)-1; else result32 = ((int32_t)rs1_lo == INT32_MIN && (int32_t)rs2_lo == -1) ? rs1_lo : (uint32_t)((int32_t)rs1_lo / (int32_t)rs2_lo); break; // DIVW
							case 5: if( rs2_lo == 0 ) result32 = 0xFFFFFFFF; else result32 = rs1_lo / rs2_lo; break; // DIVUW
							case 6: if( rs2_lo == 0 ) result32 = rs1_lo; else result32 = ((int32_t)rs1_lo == INT32_MIN && (int32_t)rs2_lo == -1) ? 0 : (uint32_t)((int32_t)rs1_lo % (int32_t)rs2_lo); break; // REMW
							case 7: if( rs2_lo == 0 ) result32 = rs1_lo; else result32 = rs1_lo % rs2_lo; break; // REMUW
							default: trap = (2+1); result32 = 0;
						}
					}
					else
					{
						switch( (ir>>12)&7 )
						{
							case 0: result32 = (ir & 0x40000000) ? (rs1_lo - rs2_lo) : (rs1_lo + rs2_lo); break; // ADDW / SUBW
							case 1: result32 = rs1_lo << (rs2_lo & 0x1F); break;                                   // SLLW
							case 5: result32 = (ir & 0x40000000) ? (uint32_t)((int32_t)rs1_lo >> (rs2_lo & 0x1F)) : (rs1_lo >> (rs2_lo & 0x1F)); break; // SRAW / SRLW
							default: trap = (2+1); result32 = 0;
						}
					}
					if( !trap ) rval = rv64_sext32( result32 );
					break;
				}
				case 0x0f: // Fence (0b0001111)
					rdid = 0;   // We ignore fences in this impl.
					break;
				case 0x73: // Zifencei+Zicsr (0b1110011)
				{
					uint32_t csrno = ir >> 20;
					uint32_t microop = ( ir >> 12 ) & 0x7;
					if( (microop & 3) ) // Zicsr function
					{
						int rs1imm = (ir >> 15) & 0x1f;
						uint64_t rs1 = REG(rs1imm);
						uint64_t writeval = rs1;

						switch( csrno )
						{
						case 0x340: rval = CSR( mscratch ); break;
						case 0x305: rval = CSR( mtvec ); break;
						case 0x304: rval = CSR( mie ); break;
						case 0xC00: rval = cycle; break;
						case 0x344: rval = CSR( mip ); break;
						case 0x341: rval = CSR( mepc ); break;
						case 0x300: rval = CSR( mstatus ); break;
						case 0x342: rval = CSR( mcause ); break;
						case 0x343: rval = CSR( mtval ); break;
						case 0xf11: rval = 0xff0ff0ff; break; //mvendorid
						case 0x301: rval = 0x8000000000801101ULL; break; //misa: XLEN=64, IMA+X
						default:
							MINIRV64_OTHERCSR_READ( csrno, rval );
							break;
						}

						switch( microop )
						{
							case 1: writeval = rs1; break;              //CSRRW
							case 2: writeval = rval | rs1; break;       //CSRRS
							case 3: writeval = rval & ~rs1; break;      //CSRRC
							case 5: writeval = rs1imm; break;           //CSRRWI
							case 6: writeval = rval | rs1imm; break;    //CSRRSI
							case 7: writeval = rval & ~(uint64_t)rs1imm; break;    //CSRRCI
						}

						switch( csrno )
						{
						case 0x340: SETCSR( mscratch, writeval ); break;
						case 0x305: SETCSR( mtvec, writeval ); break;
						case 0x304: SETCSR( mie, writeval ); break;
						case 0x344: SETCSR( mip, writeval ); break;
						case 0x341: SETCSR( mepc, writeval ); break;
						case 0x300: SETCSR( mstatus, writeval ); break;
						case 0x342: SETCSR( mcause, writeval ); break;
						case 0x343: SETCSR( mtval, writeval ); break;
						default:
							MINIRV64_OTHERCSR_WRITE( csrno, writeval );
							break;
						}
					}
					else if( microop == 0x0 ) // "SYSTEM" 0b000
					{
						rdid = 0;
						if( ( ( csrno & 0xff ) == 0x02 ) )  // MRET
						{
							uint64_t startmstatus = CSR( mstatus );
							uint32_t startextraflags = CSR( extraflags );
							SETCSR( mstatus , (( startmstatus & 0x80) >> 4) | ((startextraflags&3) << 11) | 0x80 );
							SETCSR( extraflags, (startextraflags & ~3) | ((uint32_t)(startmstatus >> 11) & 3) );
							pc = CSR( mepc ) -4;
						} else {
							switch (csrno) {
							case 0:
								trap = ( CSR( extraflags ) & 3) ? (11+1) : (8+1); // ECALL
								break;
							case 1:
								trap = (3+1); break; // EBREAK
							case 0x105: //WFI
								CSR( mstatus ) |= 8;
								CSR( extraflags ) |= 4;

								if( CSR( cyclel ) > cycle ) CSR( cycleh )++;
								SETCSR( cyclel, cycle );

								MINIRV64_POSTEXEC( pc, ir, trap );

								SETCSR( pc, pc + 4 );
								return 1;
							default:
								trap = (2+1); break;
							}
						}
					}
					else
						trap = (2+1);
					break;
				}
				case 0x2f: // RV64A — Atomic (0b0101111)
				{
					uint64_t rs1 = REG((ir >> 15) & 0x1f);
					uint64_t rs2 = REG((ir >> 20) & 0x1f);
					uint32_t irmid = ( ir>>27 ) & 0x1f;
					uint32_t funct3 = (ir >> 12) & 0x7;

					if( funct3 == 2 ) // .W (32-bit atomics)
					{
						if( rs1 < MINIRV64_RAM_IMAGE_OFFSET || rs1 - MINIRV64_RAM_IMAGE_OFFSET >= MINI_RV64_RAM_SIZE - 3 )
						{
							trap = (7+1);
							rval = rs1;
						}
						else
						{
							uint32_t off = (uint32_t)(rs1 - MINIRV64_RAM_IMAGE_OFFSET);
							uint32_t loaded = MINIRV64_LOAD4( off );
							rval = rv64_sext32( loaded ); // LR.W/AMO*.W sign-extend to 64

							uint32_t dowrite = 1;
							uint32_t writeval = (uint32_t)rs2;
							switch( irmid )
							{
								case 2: //LR.W
									dowrite = 0;
									CSR( extraflags ) = (CSR( extraflags ) & 0x07) | (off<<3);
									break;
								case 3: //SC.W
								{
									uint32_t match = ( CSR( extraflags ) >> 3 != ( off & 0x1fffffff ) );
									rval = match; // 0 = success, 1 = fail
									dowrite = !match;
									writeval = (uint32_t)rs2;
									break;
								}
								case 1: break; //AMOSWAP.W
								case 0: writeval = (uint32_t)rs2 + loaded; break; //AMOADD.W
								case 4: writeval = (uint32_t)rs2 ^ loaded; break; //AMOXOR.W
								case 12: writeval = (uint32_t)rs2 & loaded; break; //AMOAND.W
								case 8: writeval = (uint32_t)rs2 | loaded; break; //AMOOR.W
								case 16: writeval = ((int32_t)(uint32_t)rs2<(int32_t)loaded)?(uint32_t)rs2:loaded; break; //AMOMIN.W
								case 20: writeval = ((int32_t)(uint32_t)rs2>(int32_t)loaded)?(uint32_t)rs2:loaded; break; //AMOMAX.W
								case 24: writeval = ((uint32_t)rs2<loaded)?(uint32_t)rs2:loaded; break; //AMOMINU.W
								case 28: writeval = ((uint32_t)rs2>loaded)?(uint32_t)rs2:loaded; break; //AMOMAXU.W
								default: trap = (2+1); dowrite = 0; break;
							}
							if( dowrite ) MINIRV64_STORE4( off, writeval );
						}
					}
					else if( funct3 == 3 ) // .D (64-bit atomics)
					{
						if( rs1 < MINIRV64_RAM_IMAGE_OFFSET || rs1 - MINIRV64_RAM_IMAGE_OFFSET >= MINI_RV64_RAM_SIZE - 7 )
						{
							trap = (7+1);
							rval = rs1;
						}
						else
						{
							uint32_t off = (uint32_t)(rs1 - MINIRV64_RAM_IMAGE_OFFSET);
							uint64_t loaded = MINIRV64_LOAD8( off );
							rval = loaded;

							uint32_t dowrite = 1;
							uint64_t writeval = rs2;
							switch( irmid )
							{
								case 2: //LR.D
									dowrite = 0;
									CSR( extraflags ) = (CSR( extraflags ) & 0x07) | (off<<3);
									break;
								case 3: //SC.D
								{
									uint32_t match = ( CSR( extraflags ) >> 3 != ( off & 0x1fffffff ) );
									rval = match; // 0 = success, 1 = fail
									dowrite = !match;
									writeval = rs2;
									break;
								}
								case 1: break; //AMOSWAP.D
								case 0: writeval = rs2 + loaded; break; //AMOADD.D
								case 4: writeval = rs2 ^ loaded; break; //AMOXOR.D
								case 12: writeval = rs2 & loaded; break; //AMOAND.D
								case 8: writeval = rs2 | loaded; break; //AMOOR.D
								case 16: writeval = ((int64_t)rs2<(int64_t)loaded)?rs2:loaded; break; //AMOMIN.D
								case 20: writeval = ((int64_t)rs2>(int64_t)loaded)?rs2:loaded; break; //AMOMAX.D
								case 24: writeval = (rs2<loaded)?rs2:loaded; break; //AMOMINU.D
								case 28: writeval = (rs2>loaded)?rs2:loaded; break; //AMOMAXU.D
								default: trap = (2+1); dowrite = 0; break;
							}
							if( dowrite ) MINIRV64_STORE8( off, writeval );
						}
					}
					else
					{
						trap = (2+1); // Only .W and .D atomics supported
					}
					break;
				}
				default: trap = (2+1); // Fault: Invalid opcode.
			}

			// If there was a trap, do NOT allow register writeback.
			if( trap ) {
				SETCSR( pc, pc );
				MINIRV64_POSTEXEC( pc, ir, trap );
				break;
			}

			if( rdid )
			{
				REGSET( rdid, rval );
			}
		}

		MINIRV64_POSTEXEC( pc, ir, trap );

		pc += 4;
	}

	// Handle traps and interrupts.
	if( trap )
	{
		if( trap & 0x8000000000000000ULL ) // MSB set = interrupt
		{
			SETCSR( mcause, trap );
			SETCSR( mtval, 0 );
			pc += 4;
		}
		else
		{
			SETCSR( mcause,  trap - 1 );
			SETCSR( mtval, (trap > 5 && trap <= 8)? rval : pc );
		}
		SETCSR( mepc, pc );
		SETCSR( mstatus, (( CSR( mstatus ) & 0x08) << 4) | (( CSR( extraflags ) & 3 ) << 11) );
		pc = (CSR( mtvec ) - 4);

		// If trapping, always enter machine mode.
		CSR( extraflags ) |= 3;

		trap = 0;
		pc += 4;
	}

	if( CSR( cyclel ) > cycle ) CSR( cycleh )++;
	SETCSR( cyclel, cycle );
	SETCSR( pc, pc );
	return 0;
}

#endif

#endif
