import { useState } from "react";
import { Header, type TabId } from "./components/Header";
import { useSimulator } from "./hooks/useSimulator";
import { About } from "./pages/About";
import { Results } from "./pages/Results";
import { Simulator } from "./pages/Simulator";

export default function App() {
  const [tab, setTab] = useState<TabId>("simulator");
  const sim = useSimulator(); // lives above the tabs so a run survives switching pages
  return (
    <>
      <Header tab={tab} onTab={setTab} />
      {tab === "simulator" && <Simulator sim={sim} />}
      {tab === "results" && <Results />}
      {tab === "about" && <About />}
    </>
  );
}
