# vac-bypasser
the valve anti cheat bypass module 


	constexpr auto LoadVacPtr = static_cast<void*>(SIG_SCAN(m_SteamBaseAddr, XOR("55 8B EC 83 EC ? 53 56 8B 75 ? 32 FF")));
	constexpr auto CRC32Ptr = static_cast<void*>(SIG_SCAN(m_SteamBaseAddr, XOR("55 8B EC 80 3D ? ? ? ? ? 56 8B F1")));
  HOOK(LoadVacPtr, hooklv, scan::m_lv);
	HOOK(CRC32Ptr, hookcrc, scan::m_crc32);
