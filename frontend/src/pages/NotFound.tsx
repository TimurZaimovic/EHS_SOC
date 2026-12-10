import { Link } from "react-router-dom";

export function NotFoundPage() {
  return (
    <div className="panel state-box">
      <h2>There's no page at this address</h2>
      <p>
        <Link to="/">Go to the overview</Link>
      </p>
    </div>
  );
}
