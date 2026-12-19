#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <direct.h>
#include <fstream>
#include <iostream>
#include <process.h>
#include <sstream>
#include <string>
#include <vector>

#include "libdecomp.hh"
#include "loadimage.hh"
#include "sleigh_arch.hh"
#include "embed_langs.inc"

using namespace ghidra;

class MemLoadImage : public LoadImage {
  uintb base_addr;
  std::vector<uint8_t> data;
  AddrSpace *code_space;

public:
  MemLoadImage(const std::string &fname, uintb base, std::vector<uint8_t> bytes)
      : LoadImage(fname), base_addr(base), data(std::move(bytes)), code_space(nullptr) {}

  void attachToSpace(AddrSpace *id) { code_space = id; }

  virtual void loadFill(uint1 *ptr, int4 size, const Address &addr) override {
    std::memset(ptr, 0, static_cast<size_t>(size));
    if (code_space != nullptr && addr.getSpace() != code_space) {
      return;
    }
    uintb req = addr.getOffset();
    if (req < base_addr) {
      return;
    }
    uintb off = req - base_addr;
    if (off >= data.size()) {
      return;
    }
    size_t avail = data.size() - static_cast<size_t>(off);
    size_t to_copy = avail < static_cast<size_t>(size) ? avail : static_cast<size_t>(size);
    std::memcpy(ptr, data.data() + off, to_copy);
  }

  virtual string getArchType(void) const override { return "raw"; }
  virtual void adjustVma(long) override {}
};

class RdbgArchitecture : public SleighArchitecture {
  uintb base_vma;
  std::vector<uint8_t> image_bytes;

  virtual void buildLoader(DocumentStorage &store) override {
    collectSpecFiles(*errorstream);
    loader = new MemLoadImage(getFilename(), base_vma, std::move(image_bytes));
  }

  virtual void resolveArchitecture(void) override {
    archid = getTarget();
    SleighArchitecture::resolveArchitecture();
  }

  virtual void postSpecFile(void) override {
    Architecture::postSpecFile();
    static_cast<MemLoadImage *>(loader)->attachToSpace(getDefaultCodeSpace());
  }

public:
  RdbgArchitecture(const std::string &fname, const std::string &targ, uintb base,
                   std::vector<uint8_t> bytes, std::ostream *estream)
      : SleighArchitecture(fname, targ, estream),
        base_vma(base),
        image_bytes(std::move(bytes)) {}
};

static uintb parse_hex_u64(const std::string &s) {
  std::string clean = s;
  if (clean.rfind("0x", 0) == 0 || clean.rfind("0X", 0) == 0) {
    clean = clean.substr(2);
  }
  return std::stoull(clean, nullptr, 16);
}

static std::vector<uint8_t> read_file_bytes(const std::string &path) {
  std::ifstream in(path, std::ios::binary | std::ios::ate);
  if (!in) {
    throw LowlevelError("cannot open binary image: " + path);
  }
  std::streamsize sz = in.tellg();
  in.seekg(0, std::ios::beg);
  std::vector<uint8_t> buf(static_cast<size_t>(sz));
  if (sz > 0 && !in.read(reinterpret_cast<char *>(buf.data()), sz)) {
    throw LowlevelError("failed reading binary image: " + path);
  }
  return buf;
}

static bool dir_has_ldefs(const std::string &dir) {
  std::ifstream probe(dir + "/x86.ldefs", std::ios::binary);
  return probe.good();
}

static std::string extract_embedded_languages() {
  const char *tmp = std::getenv("TEMP");
  if (tmp == nullptr || tmp[0] == '\0') tmp = std::getenv("TMP");
  if (tmp == nullptr || tmp[0] == '\0') tmp = ".";
  std::string dir = std::string(tmp) + "\\rdbg_decomp_langs_" + std::to_string(_getpid());
  _mkdir(dir.c_str());
  for (unsigned int i = 0; i < kEmbeddedLangCount; ++i) {
    std::string path = dir + "\\" + kEmbeddedLangs[i].name;
    std::ifstream probe(path, std::ios::binary | std::ios::ate);
    if (probe.good() &&
        static_cast<unsigned long long>(probe.tellg()) == kEmbeddedLangs[i].size) {
      continue;
    }
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) {
      throw LowlevelError("cannot write embedded language file: " + path);
    }
    out.write(reinterpret_cast<const char *>(kEmbeddedLangs[i].data),
              kEmbeddedLangs[i].size);
  }
  return dir;
}

static std::string resolve_languages_dir(int argc, char **argv) {
  if (argc >= 2 && argv[1] != nullptr && argv[1][0] != '\0' && dir_has_ldefs(argv[1])) {
    return std::string(argv[1]);
  }
  return extract_embedded_languages();
}

int main(int argc, char **argv) {
  std::vector<std::string> paths;
  paths.push_back(resolve_languages_dir(argc, argv));
  startDecompilerLibrary(paths);

  Architecture *conf = nullptr;
  std::ostringstream err_log;
  std::string line;

  while (std::getline(std::cin, line)) {
    if (!line.empty() && line.back() == '\r') {
      line.pop_back();
    }
    if (line.empty()) {
      continue;
    }
    std::istringstream iss(line);
    std::string cmd;
    iss >> cmd;
    if (cmd == "QUIT") {
      break;
    }
    try {
      if (cmd == "LOAD") {
        std::string arch_id, base_str, bin_path;
        iss >> arch_id >> base_str;
        std::getline(iss >> std::ws, bin_path);
        uintb base = parse_hex_u64(base_str);
        auto bytes = read_file_bytes(bin_path);
        delete conf;
        conf = nullptr;
        err_log.str("");
        err_log.clear();
        conf = new RdbgArchitecture(bin_path, arch_id, base, std::move(bytes), &err_log);
        DocumentStorage store;
        conf->init(store);
        conf->print->setMarkup(false);
        conf->print->setOutputStream(&std::cout);
        std::cout << "<<<RDBG_OK>>>\n<<<RDBG_END>>>\n" << std::flush;
      } else if (cmd == "SYM") {
        if (conf == nullptr) {
          throw LowlevelError("no architecture loaded");
        }
        std::string addr_str, name;
        iss >> addr_str >> name;
        uintb addr_val = parse_hex_u64(addr_str);
        Address addr(conf->getDefaultCodeSpace(), addr_val);
        Scope *global = conf->symboltab->getGlobalScope();
        if (global->queryFunction(addr) == nullptr) {
          global->addFunction(addr, name);
        }
        std::cout << "<<<RDBG_OK>>>\n<<<RDBG_END>>>\n" << std::flush;
      } else if (cmd == "DECOMPILE") {
        if (conf == nullptr) {
          throw LowlevelError("no architecture loaded");
        }
        std::string entry_str, name;
        iss >> entry_str >> name;
        uintb entry = parse_hex_u64(entry_str);
        if (name.empty()) {
          std::ostringstream ns;
          ns << "sub_" << std::hex << entry;
          name = ns.str();
        }
        Address addr(conf->getDefaultCodeSpace(), entry);
        Scope *global = conf->symboltab->getGlobalScope();
        Funcdata *fd = global->queryFunction(addr);
        if (fd == nullptr) {
          FunctionSymbol *sym = global->addFunction(addr, name);
          if (sym != nullptr) {
            fd = sym->getFunction();
          }
        }
        if (fd == nullptr) {
          throw LowlevelError("failed to register function");
        }
        if (!fd->isProcComplete()) {
          conf->allacts.getCurrent()->reset(*fd);
          conf->allacts.getCurrent()->perform(*fd);
        }
        conf->print->docFunction(fd);
        std::cout << "\n<<<RDBG_END>>>\n" << std::flush;
      } else {
        std::cout << "<<<RDBG_ERR>>> unknown command: " << cmd << "\n<<<RDBG_END>>>\n" << std::flush;
      }
    } catch (const DecoderError &e) {
      std::cout << "<<<RDBG_ERR>>> " << e.explain << "\n<<<RDBG_END>>>\n" << std::flush;
    } catch (const LowlevelError &e) {
      std::cout << "<<<RDBG_ERR>>> " << e.explain << "\n<<<RDBG_END>>>\n" << std::flush;
    } catch (const std::exception &e) {
      std::cout << "<<<RDBG_ERR>>> " << e.what() << "\n<<<RDBG_END>>>\n" << std::flush;
    }
  }

  delete conf;
  shutdownDecompilerLibrary();
  return 0;
}
